//! Adaptive protection level: fast escalation, slow hysteretic de-escalation.
//!
//! There is one global [`Engine`] plus one engine per route that has its own
//! `adaptive:` block. [`Adaptive`] bundles them with the runtime [`Mode`].
//!
//! # Time
//!
//! `now` is **monotonic seconds** (`u64`) from an arbitrary fixed origin, never
//! decreasing; the server derives it from a start `Instant`. The server calls
//! [`Adaptive::tick`] about once per second.
//!
//! # Events
//!
//! Only **challenge-action traffic** is measured: requests that matched no route,
//! requests with a suspicious path, and requests on `challenge` routes
//! ([`RouteMatch::Default`] and [`RouteMatch::Route`] with
//! [`ActionKind::Challenge`](crate::config::ActionKind::Challenge)). Requests on
//! `pass` and `ratelimit` routes, and their upstream statuses, are recorded
//! nowhere: legitimate bulk webhook or API traffic must not raise the level for
//! pages, and the gate can only act on challenge traffic anyway. Reserved paths
//! (`/.powgate/...`) are never recorded.
//!
//! The server passes every event of a non-reserved request to
//! [`Adaptive::record`] together with the request's [`RouteMatch`]; `record`
//! ignores events of `pass` and `ratelimit` routes, feeds the rest to the global
//! engine, and also to the engine of the matched route if that route has one:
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
//! `cooldown` seconds, hysteresis `h`.
//!
//! State: a ring of the last `W` one-second buckets, each holding three counters
//! (requests, not-found, challenged); an open bucket that [`Engine::record`]
//! increments (lock-free atomics); `level` (starts at 0); `calm_since: Option<u64>`;
//! `last_tick` (the `now` given to [`Engine::new`]).
//!
//! [`Engine::tick`]`(now)`:
//!
//! 1. If `now <= last_tick`, do nothing and return `None`.
//! 2. Let `e = now - last_tick`. Push `min(e - 1, W)` empty buckets, then the open
//!    bucket's counts (taken atomically, resetting them to 0) as the newest bucket;
//!    keep only the newest `W`. Set `last_tick = now`.
//! 3. Rates over the window (sum of the `W` buckets divided by `W`):
//!    `rps` (requests), `nf` (upstream 404s) and `gated` (challenged requests), each
//!    per second.
//! 4. Level `i` is *triggered* iff (`levels[i].rps` is set and `rps >= rps_i`) or
//!    (`levels[i].not_found_per_sec` is set and `nf >= nf_i`). Let `target` be the
//!    highest triggered level, or 0.
//! 5. **Escalation (fast):** if `target > level`: `level = target`,
//!    `calm_since = None`, return the change.
//! 6. **De-escalation (slow):** otherwise, if `level > 0`: the engine is *calm*
//!    iff both hold for the current level:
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
//!    Known effects (documented for operators in `docs/CONFIG.md`):
//!    * a 404 scanner that the gate is absorbing on a level that also has an `rps`
//!      threshold produces no 404s while gated, so the level can drop after
//!      `cooldown`; it re-triggers within about one window, giving the scanner
//!      roughly one window of passthrough per cooldown;
//!    * on a busy route, a level with only `not_found_per_sec` can be held up by
//!      the gating of new visitors (each is refused once before solving); such a
//!      level should also get an `rps` threshold.
//!
//!    Then:
//!    * calm: if `calm_since` is `None`, set it to `now`; then, if
//!      `now - calm_since >= cooldown`, set `level -= 1` and `calm_since = None`
//!      (each further step needs a new full cooldown) and return the change;
//!    * not calm: `calm_since = None`.
//! 7. Return `None`.
//!
//! The current level is readable lock-free ([`Engine::level`]).
//!
//! # Combining engines and the mode ([`Adaptive::requirement`])
//!
//! Requests on `pass` and `ratelimit` routes get [`Requirement::NONE`] (the gate
//! does not apply to them). For challenge-action requests, let `Lg` be the global
//! level and `Lr` the route engine's level (0 if the request has no route engine).
//! `bits_g(L)` / `bits_r(L)` are the `bits` of level `L` in the respective table
//! (0 for level 0).
//!
//! * [`Mode::Off`]: `level = 0`, `bits = 0` for every request.
//! * [`Mode::Auto`]: `level = max(Lg, Lr)`, `bits = max(bits_g(Lg), bits_r(Lr))`.
//! * [`Mode::Always`]: the same with `Lg' = max(Lg, 1)` and, if the request has a
//!   route engine, `Lr' = max(Lr, 1)`; so the effective level is at least 1.
//!
//! Engines keep computing levels in every mode (for `/status`); the mode only
//! affects [`Adaptive::requirement`].

use std::fmt;
use std::str::FromStr;
use std::sync::atomic::{AtomicU8, AtomicU64, Ordering};
use std::sync::{Mutex, MutexGuard, PoisonError};

use crate::config::{ActionKind, AdaptiveConfig, Level, Route, RouteAction};
use crate::policy::RouteMatch;

/// Longest window an engine uses, in seconds: the upper bound `docs/CONFIG.md` sets
/// for `window`. [`Engine::new`] clamps to `1..=MAX_WINDOW_SECS`, which changes
/// nothing for a validated configuration and keeps a hand-built one from dividing
/// by zero or allocating an unbounded ring.
const MAX_WINDOW_SECS: u32 = 300;

/// Runtime protection mode (`mode:` key, admin `PUT /mode`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum Mode {
    /// Never challenge (rate-limit routes still apply).
    Off,
    /// Challenge according to the adaptive levels (the default).
    #[default]
    Auto,
    /// Challenge at least at level 1 everywhere, more if the engines say so.
    Always,
}

impl Mode {
    /// `"off"`, `"auto"` or `"always"`.
    pub fn as_str(self) -> &'static str {
        match self {
            Mode::Off => "off",
            Mode::Auto => "auto",
            Mode::Always => "always",
        }
    }
}

impl fmt::Display for Mode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Error for a string that is not exactly `off`, `auto` or `always`.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
#[error("invalid mode {0:?}: expected \"off\", \"auto\" or \"always\"")]
pub struct ParseModeError(pub String);

impl FromStr for Mode {
    type Err = ParseModeError;

    /// Exact, case-sensitive match; no trimming.
    fn from_str(s: &str) -> Result<Mode, ParseModeError> {
        match s {
            "off" => Ok(Mode::Off),
            "auto" => Ok(Mode::Auto),
            "always" => Ok(Mode::Always),
            other => Err(ParseModeError(other.to_owned())),
        }
    }
}

/// Something the server observed about a challenge-action request.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Event {
    /// A request (counted before the decision).
    Request,
    /// The upstream answered the forwarded request with this status code.
    /// Only `404` is counted in v0.1.
    UpstreamStatus(u16),
    /// The gate refused the request for lack of a satisfying token
    /// (`503` challenge page or `429 challenge_required`, JSON or HTML).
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
    /// Current level (mode not applied).
    pub level: u8,
    /// Requests per second over the window.
    pub rps: f64,
    /// Upstream 404s per second over the window.
    pub not_found_per_sec: f64,
    /// Challenged requests (`Event::Challenged`) per second over the window.
    pub gated_per_sec: f64,
    /// Seconds the current level has been calm, if it is calm.
    pub calm_for_secs: Option<u64>,
}

/// Event counts of one one-second bucket.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct Counts {
    /// [`Event::Request`].
    requests: u64,
    /// [`Event::UpstreamStatus`] with status 404.
    not_found: u64,
    /// [`Event::Challenged`].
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

/// The open bucket that [`Engine::record`] increments between two ticks.
///
/// The counters are drained by every tick, so they cannot realistically wrap
/// (that would take 2^64 events between two ticks); `fetch_add` keeps `record` a
/// single atomic instruction.
#[derive(Debug, Default)]
struct OpenBucket {
    requests: AtomicU64,
    not_found: AtomicU64,
    challenged: AtomicU64,
}

impl OpenBucket {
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

/// Rates over the window, per second.
#[derive(Clone, Copy, Debug, Default, PartialEq)]
struct Rates {
    requests: f64,
    not_found: f64,
    gated: f64,
}

/// The part of an engine that only [`Engine::tick`] changes (behind the mutex).
#[derive(Debug)]
struct TickState {
    ring: Ring,
    last_tick: u64,
    calm_since: Option<u64>,
    /// Rates computed by the last tick (all 0 before the first one).
    rates: Rates,
}

/// One sliding-window engine. All methods take `&self`; the type is `Send + Sync`.
pub struct Engine {
    /// `levels[i]` is level `i + 1`; at most 255 entries (levels are `u8`).
    levels: Vec<Level>,
    /// `W`: the number of one-second buckets, `1..=MAX_WINDOW_SECS`.
    window_secs: u32,
    cooldown_secs: u64,
    hysteresis: f64,
    /// Incremented by `record`, drained by `tick`.
    open: OpenBucket,
    /// The current level. Read lock-free; written only by `tick`, under `state`.
    level: AtomicU8,
    state: Mutex<TickState>,
}

impl Engine {
    /// Creates an engine at level 0 whose first window starts at `now`.
    ///
    /// `window` and `cooldown` are used in whole seconds. Values outside the range
    /// that configuration validation enforces cannot make the engine panic: the
    /// window is clamped to 1..=300 seconds and only the first 255 levels are
    /// used (a level is a `u8`).
    pub fn new(config: &AdaptiveConfig, now: u64) -> Engine {
        let window_secs = u32::try_from(config.window.as_secs())
            .unwrap_or(u32::MAX)
            .clamp(1, MAX_WINDOW_SECS);
        let ring_len = usize::try_from(window_secs).unwrap_or(1);
        Engine {
            levels: config
                .levels
                .iter()
                .take(usize::from(u8::MAX))
                .copied()
                .collect(),
            window_secs,
            cooldown_secs: config.cooldown.as_secs(),
            hysteresis: config.hysteresis,
            open: OpenBucket::default(),
            level: AtomicU8::new(0),
            state: Mutex::new(TickState {
                ring: Ring::new(ring_len),
                last_tick: now,
                calm_since: None,
                rates: Rates::default(),
            }),
        }
    }

    /// Counts an event in the open bucket. Lock-free; called on every request.
    pub fn record(&self, event: Event) {
        let counter = match event {
            Event::Request => &self.open.requests,
            Event::UpstreamStatus(404) => &self.open.not_found,
            Event::UpstreamStatus(_) => return,
            Event::Challenged => &self.open.challenged,
        };
        counter.fetch_add(1, Ordering::Relaxed);
    }

    /// Closes the open bucket and recomputes the level (see the module docs).
    /// Returns the change, if the level changed.
    pub fn tick(&self, now: u64) -> Option<LevelChange> {
        let mut state = self.lock_state();

        // Step 1: `now` must be later than the last tick (the open bucket keeps
        // its events until then).
        let elapsed = now.checked_sub(state.last_tick).filter(|&e| e > 0)?;

        // Step 2.
        state.ring.push_empty(elapsed.saturating_sub(1));
        state.ring.push(self.open.take());
        state.last_tick = now;

        // Step 3.
        let sums = state.ring.sums();
        let w = f64::from(self.window_secs);
        let rates = Rates {
            requests: sums.requests as f64 / w,
            not_found: sums.not_found as f64 / w,
            gated: sums.challenged as f64 / w,
        };
        state.rates = rates;

        // The level only changes under the lock, which we hold.
        let level = self.level.load(Ordering::Relaxed);

        // Steps 4 and 5: fast escalation.
        let target = self.target(&rates);
        if target > level {
            state.calm_since = None;
            self.level.store(target, Ordering::Release);
            return Some(LevelChange {
                from: level,
                to: target,
            });
        }

        // Step 6: slow de-escalation, judged against the current level.
        if let Some(lower) = level.checked_sub(1) {
            if self.is_calm(level, &rates) {
                let since = *state.calm_since.get_or_insert(now);
                if now.saturating_sub(since) >= self.cooldown_secs {
                    state.calm_since = None;
                    self.level.store(lower, Ordering::Release);
                    return Some(LevelChange {
                        from: level,
                        to: lower,
                    });
                }
            } else {
                state.calm_since = None;
            }
        }

        // Step 7.
        None
    }

    /// The current level (0..=number of configured levels). Lock-free.
    pub fn level(&self) -> u8 {
        self.level.load(Ordering::Acquire)
    }

    /// `bits` of `level` in this engine's table: 0 for level 0; levels above the
    /// table are clamped to the last level.
    pub fn bits_at(&self, level: u8) -> u8 {
        self.spec(level).map_or(0, |spec| spec.bits)
    }

    /// Current metrics.
    ///
    /// The rates are those of the window closed by the last tick (all 0 before
    /// the first tick), and `calm_for_secs` is measured up to that tick.
    pub fn snapshot(&self) -> EngineSnapshot {
        let state = self.lock_state();
        EngineSnapshot {
            level: self.level.load(Ordering::Relaxed),
            rps: state.rates.requests,
            not_found_per_sec: state.rates.not_found,
            gated_per_sec: state.rates.gated,
            calm_for_secs: state
                .calm_since
                .map(|since| state.last_tick.saturating_sub(since)),
        }
    }

    /// Locks the tick state. The critical sections cannot panic, but a poisoned
    /// lock is recovered rather than propagated anyway: the state stays
    /// consistent between statements.
    fn lock_state(&self) -> MutexGuard<'_, TickState> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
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
    }
}

fn mode_from_u8(value: u8) -> Mode {
    match value {
        0 => Mode::Off,
        2 => Mode::Always,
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
    /// `routes`).
    pub fn new(global: &AdaptiveConfig, routes: &[Route], mode: Mode, now: u64) -> Adaptive {
        Adaptive {
            mode: AtomicU8::new(mode_to_u8(mode)),
            global: Engine::new(global, now),
            routes: routes
                .iter()
                .map(|route| match &route.action {
                    RouteAction::Challenge {
                        adaptive: Some(config),
                    } => Some(Engine::new(config, now)),
                    _ => None,
                })
                .collect(),
        }
    }

    /// The current mode.
    pub fn mode(&self) -> Mode {
        mode_from_u8(self.mode.load(Ordering::Acquire))
    }

    /// Changes the mode (takes effect for the next [`Adaptive::requirement`] call).
    pub fn set_mode(&self, mode: Mode) {
        self.mode.store(mode_to_u8(mode), Ordering::Release);
    }

    /// Records `event` of a request that matched `route`: ignored for `pass` and
    /// `ratelimit` routes; otherwise recorded in the global engine and, if the
    /// route has its own engine, in that engine too. Lock-free.
    pub fn record(&self, route: RouteMatch, event: Event) {
        let Some(route_engine) = self.challenge_route_engine(route) else {
            return;
        };
        self.global.record(event);
        if let Some(engine) = route_engine {
            engine.record(event);
        }
    }

    /// Ticks every engine. Returns the level changes (`None` = global engine).
    pub fn tick(&self, now: u64) -> Vec<(Option<usize>, LevelChange)> {
        let mut changes = Vec::new();
        if let Some(change) = self.global.tick(now) {
            changes.push((None, change));
        }
        for (index, engine) in self.routes.iter().enumerate() {
            if let Some(change) = engine.as_ref().and_then(|engine| engine.tick(now)) {
                changes.push((Some(index), change));
            }
        }
        changes
    }

    /// The requirement for a request that matched `route`; see the module docs.
    /// [`Requirement::NONE`] for `pass` and `ratelimit` routes. Lock-free.
    pub fn requirement(&self, route: RouteMatch) -> Requirement {
        let Some(route_engine) = self.challenge_route_engine(route) else {
            return Requirement::NONE;
        };
        let floor = match self.mode() {
            Mode::Off => return Requirement::NONE,
            Mode::Auto => 0,
            Mode::Always => 1,
        };
        let global_level = self.global.level().max(floor);
        let mut requirement = Requirement {
            level: global_level,
            bits: self.global.bits_at(global_level),
        };
        if let Some(engine) = route_engine {
            let route_level = engine.level().max(floor);
            requirement.level = requirement.level.max(route_level);
            requirement.bits = requirement.bits.max(engine.bits_at(route_level));
        }
        requirement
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
        for m in [Mode::Off, Mode::Auto, Mode::Always] {
            assert_eq!(m.as_str().parse::<Mode>(), Ok(m));
            assert_eq!(m.to_string(), m.as_str());
        }
        assert!("Auto".parse::<Mode>().is_err());
        assert!(" auto".parse::<Mode>().is_err());
        assert!("".parse::<Mode>().is_err());
        assert_eq!(Mode::default(), Mode::Auto);
    }

    #[test]
    fn requirement_none() {
        assert_eq!(Requirement::default(), Requirement::NONE);
        assert!(!Requirement::NONE.is_active());
        assert!(Requirement { level: 1, bits: 16 }.is_active());
    }

    #[test]
    fn shared_types_are_send_sync() {
        fn assert_send_sync<T: Send + Sync>() {}
        assert_send_sync::<Engine>();
        assert_send_sync::<Adaptive>();
    }

    use std::num::NonZeroU32;
    use std::ops::RangeInclusive;
    use std::sync::atomic::AtomicBool;
    use std::time::Duration;

    const NO_CHANGES: [(u64, LevelChange); 0] = [];

    fn lvl(bits: u8, rps: Option<f64>, not_found_per_sec: Option<f64>) -> Level {
        Level {
            bits,
            rps,
            not_found_per_sec,
        }
    }

    fn config(window: u64, cooldown: u64, hysteresis: f64, levels: Vec<Level>) -> AdaptiveConfig {
        AdaptiveConfig {
            window: Duration::from_secs(window),
            cooldown: Duration::from_secs(cooldown),
            hysteresis,
            max_bits: 22,
            levels,
        }
    }

    /// The default configuration: window 10 s, cooldown 300 s, hysteresis 0.7,
    /// level 1 = { bits 16, rps 200, not_found_per_sec 30 }, level 2 = { bits 20, rps 800 }.
    fn default_engine(now: u64) -> Engine {
        Engine::new(&AdaptiveConfig::default(), now)
    }

    fn change(from: u8, to: u8) -> LevelChange {
        LevelChange { from, to }
    }

    /// Records `(requests, upstream 404s, challenged)` events.
    fn feed(engine: &Engine, (requests, not_found, challenged): (u64, u64, u64)) {
        for _ in 0..requests {
            engine.record(Event::Request);
        }
        for _ in 0..not_found {
            engine.record(Event::UpstreamStatus(404));
        }
        for _ in 0..challenged {
            engine.record(Event::Challenged);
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
            if let Some(c) = engine.tick(now) {
                changes.push((now, c));
            }
        }
        changes
    }

    #[test]
    fn escalation_is_immediate_at_the_threshold() {
        let e = default_engine(0);
        feed(&e, (1999, 0, 0));
        assert_eq!(e.tick(1), None, "199.9 rps");
        assert_eq!(e.level(), 0);
        feed(&e, (1, 0, 0));
        assert_eq!(e.tick(2), Some(change(0, 1)), "exactly 200 rps triggers");
        assert_eq!(e.level(), 1);

        // The 404 threshold triggers on its own.
        let e = default_engine(0);
        feed(&e, (300, 300, 0));
        assert_eq!(e.tick(1), Some(change(0, 1)));
    }

    #[test]
    fn escalation_jumps_to_the_highest_triggered_level() {
        let e = default_engine(0);
        feed(&e, (8000, 0, 0));
        assert_eq!(e.tick(1), Some(change(0, 2)));
        assert_eq!(e.bits_at(e.level()), 20);

        // From level 1 straight to level 2 too.
        let e = default_engine(0);
        feed(&e, (2000, 0, 0));
        assert_eq!(e.tick(1), Some(change(0, 1)));
        feed(&e, (6000, 0, 0));
        assert_eq!(e.tick(2), Some(change(1, 2)));

        // A higher level can trigger while a lower one does not.
        let cfg = config(
            1,
            60,
            0.7,
            vec![lvl(16, None, Some(10.0)), lvl(20, Some(100.0), None)],
        );
        let e = Engine::new(&cfg, 0);
        feed(&e, (100, 0, 0));
        assert_eq!(e.tick(1), Some(change(0, 2)));
    }

    #[test]
    fn de_escalation_waits_for_a_full_calm_cooldown() {
        let e = default_engine(0);
        feed(&e, (2000, 0, 0));
        assert_eq!(e.tick(1), Some(change(0, 1)));
        // The burst stays in the window until tick 10: still triggered, not calm.
        assert_eq!(run(&e, 2..=10, (0, 0, 0)), NO_CHANGES);
        assert_eq!(e.snapshot().calm_for_secs, None);
        // Calm from tick 11 on; level 1 holds until the whole cooldown has passed.
        assert_eq!(run(&e, 11..=310, (0, 0, 0)), NO_CHANGES);
        assert_eq!(e.snapshot().calm_for_secs, Some(299));
        assert_eq!(e.level(), 1);
        assert_eq!(e.tick(311), Some(change(1, 0)));
        assert_eq!(e.snapshot().calm_for_secs, None);
        assert_eq!(run(&e, 312..=1000, (0, 0, 0)), NO_CHANGES);
    }

    #[test]
    fn each_step_down_needs_its_own_cooldown() {
        let e = default_engine(0);
        feed(&e, (8000, 0, 0));
        assert_eq!(e.tick(1), Some(change(0, 2)));
        // Calm (for level 2) from tick 11.
        assert_eq!(run(&e, 2..=310, (0, 0, 0)), NO_CHANGES);
        assert_eq!(e.tick(311), Some(change(2, 1)));
        // Level 1 is calm at once, but needs a new full cooldown: calm from 312.
        assert_eq!(run(&e, 312..=611, (0, 0, 0)), NO_CHANGES);
        assert_eq!(e.tick(612), Some(change(1, 0)));
    }

    #[test]
    fn calm_is_reset_by_a_single_non_calm_tick() {
        // A 1 s window makes each tick's rate exactly that second's traffic.
        let cfg = config(1, 10, 0.5, vec![lvl(16, Some(100.0), None)]);
        let e = Engine::new(&cfg, 0);
        feed(&e, (100, 0, 0));
        assert_eq!(e.tick(1), Some(change(0, 1)));
        assert_eq!(run(&e, 2..=10, (10, 0, 0)), NO_CHANGES);
        assert_eq!(e.snapshot().calm_for_secs, Some(8));
        // One tick at exactly h × rps (not below it): not calm, though not
        // triggered either.
        feed(&e, (50, 0, 0));
        assert_eq!(e.tick(11), None);
        assert_eq!(e.snapshot().calm_for_secs, None);
        // Without that tick, the level would have dropped at 12; now at 12 + 10.
        assert_eq!(run(&e, 12..=21, (10, 0, 0)), NO_CHANGES);
        feed(&e, (10, 0, 0));
        assert_eq!(e.tick(22), Some(change(1, 0)));
    }

    #[test]
    fn gated_traffic_holds_a_not_found_only_level() {
        let cfg = config(1, 5, 0.7, vec![lvl(16, None, Some(10.0))]);
        let e = Engine::new(&cfg, 0);
        // A 404 scanner triggers level 1.
        feed(&e, (20, 20, 0));
        assert_eq!(e.tick(1), Some(change(0, 1)));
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
        assert_eq!(e.tick(66), Some(change(1, 0)));

        // Known effect (CONFIG.md): with an rps threshold as well, (b) compares
        // against the largest threshold, so the absorbed scanner counts as calm.
        let cfg = config(1, 5, 0.7, vec![lvl(16, Some(100.0), Some(10.0))]);
        let e = Engine::new(&cfg, 0);
        feed(&e, (20, 20, 0));
        assert_eq!(e.tick(1), Some(change(0, 1)));
        assert_eq!(run(&e, 2..=6, (20, 0, 20)), NO_CHANGES);
        feed(&e, (20, 0, 20));
        assert_eq!(e.tick(7), Some(change(1, 0)));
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
        assert_eq!(e.tick(320), Some(change(1, 0)));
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
        assert_eq!(e.tick(1), Some(change(0, 1)));
        assert_eq!(run(&e, 2..=1000, (25, 21, 0)), NO_CHANGES);
        assert_eq!((e.level(), e.snapshot().calm_for_secs), (1, None));
        // One second with 20 makes the window average 20.9: calm from tick 1001.
        assert_eq!(run(&e, 1001..=1300, (25, 20, 0)), NO_CHANGES);
        feed(&e, (25, 20, 0));
        assert_eq!(e.tick(1301), Some(change(1, 0)));
    }

    #[test]
    fn gated_rate_must_fall_below_h_times_the_largest_threshold() {
        // A not_found-only level with h = 0.5 (exact arithmetic): calm needs fewer
        // than 0.5 × 10 = 5 challenged requests per second.
        let cfg = config(1, 3, 0.5, vec![lvl(16, None, Some(10.0))]);
        let e = Engine::new(&cfg, 0);
        feed(&e, (20, 20, 0));
        assert_eq!(e.tick(1), Some(change(0, 1)));
        assert_eq!(run(&e, 2..=50, (5, 0, 5)), NO_CHANGES);
        assert_eq!(e.snapshot().calm_for_secs, None);
        // 4 per second is calm (from tick 51).
        assert_eq!(run(&e, 51..=53, (4, 0, 4)), NO_CHANGES);
        feed(&e, (4, 0, 4));
        assert_eq!(e.tick(54), Some(change(1, 0)));
    }

    #[test]
    fn skipped_ticks_and_window_gaps() {
        let e = default_engine(0);
        feed(&e, (2000, 0, 0));
        assert_eq!(e.tick(1), Some(change(0, 1)));
        // Ticks 2..=4 are skipped: they count as empty seconds, and the burst of
        // tick 1 is still in the window.
        assert_eq!(e.tick(5), None);
        assert_eq!(e.snapshot().rps, 200.0);
        // A gap longer than the window empties it.
        assert_eq!(e.tick(100), None);
        assert_eq!(e.snapshot().rps, 0.0);
        assert_eq!(e.snapshot().calm_for_secs, Some(0));
        // Calm time is measured in `now`, whether or not ticks happen meanwhile.
        assert_eq!(e.tick(399), None);
        assert_eq!(e.tick(400), Some(change(1, 0)));

        // Events recorded during a gap all land in the newest bucket.
        let e = default_engine(0);
        assert_eq!(e.tick(1), None);
        feed(&e, (2000, 0, 0));
        assert_eq!(e.tick(31), Some(change(0, 1)));
        assert_eq!(e.snapshot().rps, 200.0);

        // A `now` that does not advance is ignored; the open bucket keeps its events.
        let e = default_engine(50);
        feed(&e, (2000, 0, 0));
        assert_eq!(e.tick(49), None);
        assert_eq!(e.tick(50), None);
        assert_eq!(e.tick(0), None);
        assert_eq!((e.level(), e.snapshot().rps), (0, 0.0));
        assert_eq!(e.tick(51), Some(change(0, 1)));
        feed(&e, (8000, 0, 0));
        assert_eq!(e.tick(40), None);
        assert_eq!(e.level(), 1);

        // Extreme times neither panic nor overflow.
        let e = default_engine(0);
        feed(&e, (2000, 0, 0));
        assert_eq!(e.tick(u64::MAX), Some(change(0, 1)));
        assert_eq!(e.tick(u64::MAX), None);
        let e = default_engine(u64::MAX);
        feed(&e, (8000, 0, 0));
        assert_eq!(e.tick(u64::MAX), None);
        assert_eq!(e.level(), 0);
    }

    #[test]
    fn only_404_counts_as_not_found() {
        let e = default_engine(0);
        for status in [0, 200, 301, 403, 410, 429, 500, 503, u16::MAX] {
            for _ in 0..1000 {
                e.record(Event::UpstreamStatus(status));
            }
        }
        for _ in 0..10 {
            e.record(Event::UpstreamStatus(404));
        }
        assert_eq!(e.tick(1), None);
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
        assert_eq!(e.tick(8), None);
        assert_eq!(
            e.snapshot(),
            EngineSnapshot {
                level: 0,
                rps: 10.0,
                not_found_per_sec: 2.0,
                gated_per_sec: 3.0,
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
        let empty = Engine::new(&config(10, 300, 0.7, vec![]), 0);
        assert_eq!([0, 1, u8::MAX].map(|l| empty.bits_at(l)), [0, 0, 0]);
        // Without levels nothing triggers.
        feed(&empty, (1_000_000, 1_000_000, 1_000_000));
        assert_eq!(empty.tick(1), None);
    }

    #[test]
    fn out_of_range_configs_do_not_panic() {
        // Zero window and cooldown, 300 levels, NaN hysteresis.
        let levels = (1..=300)
            .map(|i| lvl(16, Some(f64::from(i)), None))
            .collect();
        let e = Engine::new(&config(0, 0, f64::NAN, levels), 0);
        feed(&e, (1000, 0, 0));
        // The window is clamped to 1 s, and only the first 255 levels exist.
        assert_eq!(e.tick(1), Some(change(0, 255)));
        assert_eq!(e.bits_at(255), 16);
        // With a NaN hysteresis nothing is ever calm.
        assert_eq!(e.tick(2), None);
        assert_eq!(e.level(), 255);
        // A window above 300 s is clamped to 300 s.
        let e = Engine::new(
            &config(1_000_000, 1, 0.7, vec![lvl(16, Some(1.0), None)]),
            0,
        );
        feed(&e, (300, 0, 0));
        assert_eq!(e.tick(1), Some(change(0, 1)));
        assert_eq!(e.snapshot().rps, 1.0);
    }

    fn route(prefix: &str, action: RouteAction) -> Route {
        Route {
            prefix: prefix.to_owned(),
            action,
        }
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
            a.record(route, event);
        }
    }

    fn req(level: u8, bits: u8) -> Requirement {
        Requirement { level, bits }
    }

    #[test]
    fn pass_and_ratelimit_traffic_is_ignored() {
        let a = Adaptive::new(&AdaptiveConfig::default(), &routes(), Mode::Auto, 0);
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
        assert_eq!(a.tick(2), [(None, change(0, 1)), (Some(2), change(0, 1))]);
        let s = a.snapshot();
        assert_eq!((s.global.level, s.global.rps), (1, 200.0));
        assert_eq!(
            s.routes,
            [(
                2,
                EngineSnapshot {
                    level: 1,
                    rps: 10.0,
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
        let a = Adaptive::new(&AdaptiveConfig::default(), &routes(), Mode::Auto, 0);
        let gated = [RouteMatch::Default, SEARCH, BLOG];
        assert_eq!(a.mode(), Mode::Auto);
        for r in gated {
            assert_eq!(a.requirement(r), Requirement::NONE);
        }
        a.set_mode(Mode::Always);
        assert_eq!(a.mode(), Mode::Always);
        assert_eq!(a.requirement(RouteMatch::Default), req(1, 16));
        // No route engine: the global table alone.
        assert_eq!(a.requirement(BLOG), req(1, 16));
        // The route engine is lifted to its level 1 as well.
        assert_eq!(a.requirement(SEARCH), req(1, 18));
        a.set_mode(Mode::Off);
        assert_eq!(a.mode(), Mode::Off);
        for r in gated {
            assert_eq!(a.requirement(r), Requirement::NONE);
        }

        // The engines keep working in mode off.
        record_n(&a, RouteMatch::Default, Event::Request, 8000);
        assert_eq!(a.tick(1), [(None, change(0, 2))]);
        assert_eq!(a.global().level(), 2);
        assert_eq!(a.snapshot().mode, Mode::Off);
        for r in gated {
            assert_eq!(a.requirement(r), Requirement::NONE);
        }
        a.set_mode(Mode::Auto);
        assert_eq!(a.requirement(RouteMatch::Default), req(2, 20));
        assert_eq!(a.requirement(SEARCH), req(2, 20));
        a.set_mode(Mode::Always);
        assert_eq!(a.requirement(RouteMatch::Default), req(2, 20));

        // The gate never applies to pass and ratelimit routes.
        for mode in [Mode::Off, Mode::Auto, Mode::Always] {
            a.set_mode(mode);
            assert_eq!(a.requirement(PASS), Requirement::NONE);
            assert_eq!(a.requirement(RATELIMIT), Requirement::NONE);
        }
    }

    #[test]
    fn requirement_is_the_max_over_global_and_route_engines() {
        // Route 1's table has fewer bits than the global one.
        let low_bits = AdaptiveConfig {
            levels: vec![lvl(10, Some(1.0), None), lvl(12, Some(2.0), None)],
            ..AdaptiveConfig::default()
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
        let a = Adaptive::new(&AdaptiveConfig::default(), &routes, Mode::Auto, 0);

        // Only the route engine is up: its level and bits.
        record_n(&a, search, Event::Request, 100);
        assert_eq!(a.tick(1), [(Some(0), change(0, 1))]);
        assert_eq!(a.requirement(search), req(1, 18));
        assert_eq!(a.requirement(RouteMatch::Default), Requirement::NONE);
        assert_eq!(a.requirement(cheap), Requirement::NONE);

        // Global level 2 (20 bits) beats the route's level 1 (18 bits).
        record_n(&a, RouteMatch::Default, Event::Request, 8000);
        assert_eq!(a.tick(2), [(None, change(0, 2))]);
        assert_eq!(a.requirement(search), req(2, 20));

        // Level and bits are maximized separately: the route engine's level 2 has
        // fewer bits than the global level 1.
        let a = Adaptive::new(&AdaptiveConfig::default(), &routes, Mode::Auto, 0);
        record_n(&a, cheap, Event::Request, 2000);
        assert_eq!(a.tick(1), [(None, change(0, 1)), (Some(1), change(0, 2))]);
        assert_eq!(a.requirement(cheap), req(2, 16));
        assert_eq!(a.requirement(RouteMatch::Default), req(1, 16));

        // In mode always both engines are lifted to level 1 first.
        let a = Adaptive::new(&AdaptiveConfig::default(), &routes, Mode::Always, 0);
        assert_eq!(a.requirement(cheap), req(1, 16));
        assert_eq!(a.requirement(search), req(1, 18));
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
        let a = Adaptive::new(&global, &routes, Mode::Auto, 0);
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
                            a.record(challenge, Event::Request);
                            let status = if i % 2 == 0 { 404 } else { 200 };
                            a.record(challenge, Event::UpstreamStatus(status));
                            a.record(RouteMatch::Default, Event::Challenged);
                            a.record(pass, Event::Request);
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
                        for (route, change) in a.tick(now) {
                            assert_eq!(route, Some(0), "the global engine stays at level 0");
                            assert!(change.from <= 2 && change.to <= 2);
                        }
                        std::thread::yield_now();
                    }
                });
            }
            s.spawn(|| {
                while !done.load(Ordering::Relaxed) {
                    let r = a.requirement(challenge);
                    assert!(r.level <= 2 && matches!(r.bits, 0 | 16 | 20), "{r:?}");
                    assert_eq!(a.requirement(pass), Requirement::NONE);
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
        let global_sums = a.global().lock_state().ring.sums();
        assert_eq!(
            global_sums,
            Counts {
                requests: total,
                not_found: total / 2,
                challenged: total,
            }
        );
        let route_sums = a.route_engine(0).unwrap().lock_state().ring.sums();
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
