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

use crate::config::{AdaptiveConfig, Route};
use crate::policy::RouteMatch;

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

/// One sliding-window engine. All methods take `&self`; the type is `Send + Sync`.
pub struct Engine {
    // Phase 2 replaces this placeholder with the real state (atomics for the open
    // bucket and the level, a mutex for the ring).
    _todo: (),
}

impl Engine {
    /// Creates an engine at level 0 whose first window starts at `now`.
    pub fn new(config: &AdaptiveConfig, now: u64) -> Engine {
        let _ = (config, now);
        todo!("Phase 2")
    }

    /// Counts an event in the open bucket. Lock-free; called on every request.
    pub fn record(&self, event: Event) {
        let _ = event;
        todo!("Phase 2")
    }

    /// Closes the open bucket and recomputes the level (see the module docs).
    /// Returns the change, if the level changed.
    pub fn tick(&self, now: u64) -> Option<LevelChange> {
        let _ = now;
        todo!("Phase 2")
    }

    /// The current level (0..=number of configured levels). Lock-free.
    pub fn level(&self) -> u8 {
        todo!("Phase 2")
    }

    /// `bits` of `level` in this engine's table: 0 for level 0; levels above the
    /// table are clamped to the last level.
    pub fn bits_at(&self, level: u8) -> u8 {
        let _ = level;
        todo!("Phase 2")
    }

    /// Current metrics.
    pub fn snapshot(&self) -> EngineSnapshot {
        todo!("Phase 2")
    }
}

/// The global engine, the per-route engines and the runtime mode.
/// All methods take `&self`; the type is `Send + Sync`.
pub struct Adaptive {
    // Phase 2 replaces this placeholder with the real state.
    _todo: (),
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
        let _ = (global, routes, mode, now);
        todo!("Phase 2")
    }

    /// The current mode.
    pub fn mode(&self) -> Mode {
        todo!("Phase 2")
    }

    /// Changes the mode (takes effect for the next [`Adaptive::requirement`] call).
    pub fn set_mode(&self, mode: Mode) {
        let _ = mode;
        todo!("Phase 2")
    }

    /// Records `event` of a request that matched `route`: ignored for `pass` and
    /// `ratelimit` routes; otherwise recorded in the global engine and, if the
    /// route has its own engine, in that engine too. Lock-free.
    pub fn record(&self, route: RouteMatch, event: Event) {
        let _ = (route, event);
        todo!("Phase 2")
    }

    /// Ticks every engine. Returns the level changes (`None` = global engine).
    pub fn tick(&self, now: u64) -> Vec<(Option<usize>, LevelChange)> {
        let _ = now;
        todo!("Phase 2")
    }

    /// The requirement for a request that matched `route`; see the module docs.
    /// [`Requirement::NONE`] for `pass` and `ratelimit` routes. Lock-free.
    pub fn requirement(&self, route: RouteMatch) -> Requirement {
        let _ = route;
        todo!("Phase 2")
    }

    /// The global engine.
    pub fn global(&self) -> &Engine {
        todo!("Phase 2")
    }

    /// The engine of route `route`, if it has one.
    pub fn route_engine(&self, route: usize) -> Option<&Engine> {
        let _ = route;
        todo!("Phase 2")
    }

    /// Metrics of every engine.
    pub fn snapshot(&self) -> AdaptiveSnapshot {
        todo!("Phase 2")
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
}
