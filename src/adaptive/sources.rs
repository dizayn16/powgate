//! The sources of one [`Engine`](super::Engine): a table with an entry per client
//! group. The rules are in the module docs of [`adaptive`](super).
//!
//! # Concurrency
//!
//! The table is a sharded map. [`Sources::record`] does everything that concerns one
//! event (add it to the source, evaluate the source, raise its level, choose the
//! engine's bucket and add the event there) while it holds the lock of the source's
//! shard: the read lock for a source that is in the table, so that requests do not
//! wait for each other, and the write lock only to insert one. [`Sources::tick`]
//! visits the shards one after the other, each under its write lock. So a tick and a
//! `record` never overlap for one source, which has these consequences:
//!
//! * no event is lost or counted twice: it belongs to the tick that takes it, or to
//!   the next one; that also holds for a source that a tick forgets;
//! * the tick finds a level that `record` raised, and cannot overwrite one;
//! * the averages and the calm time, which only the tick writes, need no atomics.
//!
//! Several `record`s of one source do overlap. Each adds its event before it reads the
//! counters, so the n-th event since the last tick sees at least `n` of them, and an
//! event that is counted towards the shared level saw the source below its threshold
//! with itself included. Overlapping events can therefore only close the gate of a
//! source a few events early, never late.
//!
//! The engine takes its own buckets a moment after the tick visited a source. Seen
//! from the source, a window of `W` ticks can thus touch `W + 1` of its seconds, which
//! makes the bound of the module docs `2 · s · T` instead of `(2 - 1/W) · s · T`: still
//! below `T` for every `s <= 0.5`.

use std::num::NonZeroUsize;
use std::sync::atomic::{AtomicU8, AtomicU64, AtomicUsize, Ordering};

use dashmap::DashMap;
use dashmap::mapref::entry::Entry;

use super::{GatedSource, Metric, NewlyGated, OpenBucket, OpenBuckets, Rates, Rules, Window};

/// A table that never held this many sources is not worth shrinking.
const SHRINK_MIN_PEAK: usize = 1024;

/// What the engine knows about one source.
#[derive(Debug)]
struct Source {
    /// Every event since the last tick, counted towards the shared level or not.
    open: OpenBucket,
    /// Moving averages as of the last tick.
    average: Rates,
    /// The source's own level. Raised by `record` and by the tick, lowered only by
    /// the tick.
    level: AtomicU8,
    /// `level` as the last tick left it: a higher one was raised since.
    ticked_level: u8,
    /// Since when the source has been calm for its level.
    calm_since: Option<u64>,
}

impl Source {
    fn new() -> Source {
        Source {
            open: OpenBucket::default(),
            average: Rates::default(),
            level: AtomicU8::new(0),
            ticked_level: 0,
            calm_since: None,
        }
    }

    /// Raises the level to `instant` if that is higher; returns the resulting level.
    fn raise(&self, instant: u8) -> u8 {
        let level = self.level.load(Ordering::Relaxed);
        if instant > level {
            self.level
                .fetch_max(instant, Ordering::Relaxed)
                .max(instant)
        } else {
            level
        }
    }

    /// Step 2 of a tick; `idle` is [`Window::idle_decay`] of the time since the last
    /// one. Returns the source's level.
    fn tick(&mut self, rules: &Rules, window: &Window, idle: f64, now: u64) -> u8 {
        self.average = window.advance(&self.average, idle, self.open.take());
        let level = *self.level.get_mut();
        // A level that was raised since the last tick starts without a calm time.
        let calm_since = self.calm_since.filter(|_| level == self.ticked_level);
        let (level, calm_since) = rules.step(level, calm_since, &self.average, now);
        *self.level.get_mut() = level;
        self.ticked_level = level;
        self.calm_since = calm_since;
        level
    }
}

/// What a tick saw of the sources.
#[derive(Debug, Default)]
pub(super) struct Scan {
    /// Sources that have a level of their own.
    pub(super) gated: usize,
    /// Those that did not have one at the last tick.
    pub(super) newly_gated: NewlyGated,
}

/// The table of sources; at most `max_sources` entries.
pub(super) struct Sources {
    /// The rules of the engine with every threshold multiplied by `source_share`.
    rules: Rules,
    window: Window,
    /// `1 / (8 W)`: a source without a level is forgotten when all its averages are
    /// below it.
    idle_below: f64,
    max_sources: usize,
    /// Keyed by the group's network. The keys are chosen by clients; the map's
    /// default hasher is randomly keyed, so they cannot be made to collide.
    table: DashMap<u128, Source>,
    /// Entries of `table`, plus the places reserved for insertions in progress. Never
    /// above `max_sources`. It spares `record` a `DashMap::len`, which locks every
    /// shard.
    tracked: AtomicUsize,
    /// Most sources at a tick since the table was last shrunk (only for the tick).
    peak: AtomicUsize,
    /// Events of sources that found the table full.
    untracked_hits: AtomicU64,
}

impl Sources {
    /// An empty table. `rules` are already scaled by `source_share`.
    pub(super) fn new(rules: Rules, window: Window, max_sources: NonZeroUsize) -> Sources {
        Sources {
            rules,
            window,
            idle_below: 1.0 / (8.0 * window.secs),
            max_sources: max_sources.get(),
            table: DashMap::new(),
            tracked: AtomicUsize::new(0),
            peak: AtomicUsize::new(0),
            untracked_hits: AtomicU64::new(0),
        }
    }

    /// Records an event of `source` in the source and in one of the engine's `open`
    /// buckets (see the module docs of [`adaptive`](super)); returns the level that the
    /// source then has of its own.
    pub(super) fn record(&self, metric: Metric, source: u128, open: &OpenBuckets) -> u8 {
        let record = |source: &Source| {
            source.open.add(metric);
            let rates = self
                .window
                .advance(&source.average, 1.0, source.open.load());
            let level = source.raise(self.rules.target(&rates));
            let bucket = if level == 0 {
                &open.counted
            } else {
                &open.attributed
            };
            bucket.add(metric);
            level
        };
        if let Some(entry) = self.table.get(&source) {
            return record(&entry);
        }
        if !self.reserve() {
            self.untracked_hits.fetch_add(1, Ordering::Relaxed);
            open.counted.add(metric);
            return 0;
        }
        match self.table.entry(source) {
            // Another request of the source was faster; its place is enough.
            Entry::Occupied(entry) => {
                self.release();
                record(entry.get())
            }
            Entry::Vacant(entry) => record(&entry.insert(Source::new())),
        }
    }

    /// Step 2 of a tick at `now`, `elapsed` seconds after the last one: updates every
    /// source and forgets the idle ones.
    pub(super) fn tick(&self, now: u64, elapsed: u64) -> Scan {
        // Between two ticks sources are only added.
        let peak = self.peak.load(Ordering::Relaxed).max(self.tracked());
        let idle = self.window.idle_decay(elapsed);
        let mut scan = Scan::default();
        self.table.retain(|&key, source| {
            let was_gated = source.ticked_level > 0;
            let level = source.tick(&self.rules, &self.window, idle, now);
            if level > 0 {
                scan.gated = scan.gated.saturating_add(1);
                if !was_gated {
                    scan.newly_gated.add(GatedSource {
                        source: key,
                        level,
                        rps: source.average.requests,
                        not_found_per_sec: source.average.not_found,
                    });
                }
                return true;
            }
            let Rates {
                requests,
                not_found,
                gated,
            } = source.average;
            let keep = [requests, not_found, gated]
                .iter()
                .any(|average| *average >= self.idle_below);
            if !keep {
                self.release();
            }
            keep
        });
        self.shrink(peak);
        scan
    }

    /// Gives memory back once the table holds less than a quarter of its peak: rarely
    /// enough that the copying is paid for by the insertions before it.
    fn shrink(&self, peak: usize) {
        let tracked = self.tracked();
        let shrink = peak >= SHRINK_MIN_PEAK && tracked < peak / 4;
        if shrink {
            self.table.shrink_to_fit();
        }
        self.peak
            .store(if shrink { tracked } else { peak }, Ordering::Relaxed);
    }

    /// The level that `source` has of its own, 0 if it has none.
    pub(super) fn level(&self, source: u128) -> u8 {
        self.table
            .get(&source)
            .map_or(0, |entry| entry.level.load(Ordering::Relaxed))
    }

    /// Sources in the table.
    pub(super) fn tracked(&self) -> usize {
        self.tracked.load(Ordering::Relaxed)
    }

    /// Events so far of sources that found the table full.
    pub(super) fn untracked_hits(&self) -> u64 {
        self.untracked_hits.load(Ordering::Relaxed)
    }

    /// Takes a place in the table; `false` if it is full. (A plain CAS loop, as in
    /// `ratelimit`; a full table costs one load.)
    fn reserve(&self) -> bool {
        let mut tracked = self.tracked.load(Ordering::Relaxed);
        while tracked < self.max_sources {
            match self.tracked.compare_exchange_weak(
                tracked,
                tracked + 1,
                Ordering::Relaxed,
                Ordering::Relaxed,
            ) {
                Ok(_) => return true,
                Err(actual) => tracked = actual,
            }
        }
        false
    }

    /// Returns a place: one that turned out not to be needed, or that of a forgotten
    /// source. Every call matches one successful [`Sources::reserve`], so the count
    /// cannot go below 0.
    fn release(&self) {
        self.tracked.fetch_sub(1, Ordering::Relaxed);
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Barrier;
    use std::sync::atomic::AtomicBool;

    use proptest::prelude::*;

    use super::super::reference::{Reference, V01};
    use super::super::tests::{MAX_SOURCES, arb_config, arb_steps, change, config, lvl};
    use super::super::{Engine, Event, LevelChange, SourcesSnapshot, Tick};
    use super::*;
    use crate::config::AdaptiveConfig;

    /// Two sources of the tests.
    const A: u128 = 1;
    const B: u128 = 2;

    /// The default configuration: a window of 10 s and a `source_share` of 0.25, so that
    /// a source gets level 1 at 50 requests/s (500 at once) or 7.5 upstream 404s/s (75
    /// at once), and level 2 at 200 requests/s (2000 at once).
    fn default_engine() -> Engine {
        Engine::new(&AdaptiveConfig::default(), MAX_SOURCES, 0)
    }

    fn engine(config: AdaptiveConfig, source_share: f64) -> Engine {
        let config = AdaptiveConfig {
            source_share: Some(source_share),
            ..config
        };
        Engine::new(&config, MAX_SOURCES, 0)
    }

    /// `n` requests of `source`; returns how many of them no gate of its own stopped.
    fn send(engine: &Engine, source: u128, n: u64) -> u64 {
        (0..n)
            .map(|_| u64::from(engine.record_request(source) == 0))
            .sum()
    }

    fn send_404s(engine: &Engine, source: u128, n: u64) {
        for _ in 0..n {
            engine.record(Event::UpstreamStatus(404), source);
        }
    }

    /// `(level, total requests/s, counted requests/s)` after the last tick.
    fn shared(engine: &Engine) -> (u8, f64, f64) {
        let s = engine.snapshot();
        assert_eq!(s.level, engine.level());
        (s.level, s.rps, s.counted.rps)
    }

    /// `(tracked, gated)` of the snapshot.
    fn sources(engine: &Engine) -> (usize, usize) {
        let s = engine.snapshot().sources;
        assert_eq!(s.tracked, engine.tracked_sources());
        (s.tracked, s.gated)
    }

    #[test]
    fn the_request_that_crosses_the_threshold_is_the_first_one_gated() {
        let e = default_engine();
        // No tick in between: 499 requests make 49.9 per second, the 500th makes 50.
        assert_eq!(send(&e, A, 499), 499);
        assert_eq!(e.source_level(A), 0);
        assert_eq!(e.record_request(A), 1);
        assert_eq!(e.source_level(A), 1);
        // Another source is not concerned.
        assert_eq!(e.record_request(B), 0);
        assert_eq!(e.source_level(B), 0);
        // The level rises further at once: the 2000th request makes 200 per second.
        assert_eq!(send(&e, A, 1499), 0);
        assert_eq!(e.source_level(A), 1);
        assert_eq!(e.record_request(A), 2);

        // The tick finds the levels as they are, and counts what was let through.
        let tick = e.tick(1);
        assert_eq!(tick.change, None);
        assert_eq!(shared(&e), (0, 200.1, 50.0));
        assert_eq!((e.source_level(A), e.source_level(B)), (2, 0));
        assert_eq!(sources(&e), (2, 1));
    }

    #[test]
    fn a_huge_burst_gets_no_further_than_its_threshold() {
        // 20 000 requests within one second, and no tick meanwhile: `source_share · T · W`
        // is 500.
        let e = default_engine();
        assert_eq!(send(&e, A, 20_000), 499);
        assert_eq!(e.source_level(A), 2);
        assert_eq!(e.tick(1).change, None);
        assert_eq!(shared(&e), (0, 2000.0, 49.9));
    }

    #[test]
    fn an_average_builds_up_over_ticks() {
        // 200 requests/s: averages of 20 and 38 after two seconds. In the third, the
        // 158th request crosses: 38 · 0.9 + 15.8 = 50.
        let e = default_engine();
        for now in 1..=2 {
            assert_eq!(send(&e, A, 200), 200);
            e.tick(now);
        }
        assert_eq!(send(&e, A, 200), 157);
        // 45 requests/s, for ever, are fewer than 50.
        for now in 3..=1000 {
            assert_eq!(send(&e, B, 45), 45);
            e.tick(now);
        }
        assert_eq!(e.source_level(B), 0);
        assert_eq!(e.level(), 0);
    }

    #[test]
    fn one_source_cannot_move_the_shared_level_whatever_it_does() {
        // Requests in second `now`, with the average that the source keeps by itself.
        type Shape = fn(u64, f64) -> u64;
        let shapes: [(&str, Shape); 8] = [
            ("just below its threshold", |_, _| 49),
            ("just above it", |_, _| 51),
            ("200 per second", |_, _| 200),
            ("a flood", |_, _| 3_000),
            ("one burst", |now, _| if now == 1 { 5_000 } else { 0 }),
            (
                "a burst every 10 s",
                |now, _| if now % 10 == 0 { 5_000 } else { 0 },
            ),
            ("rising", |now, _| 2 * now),
            // The most that is possible without ever being gated: 499 at once, then
            // whatever keeps the average at 49.9.
            ("filling up its share", |_, average| {
                ((49.95 - average * 0.9) * 10.0) as u64
            }),
        ];
        for (name, shape) in shapes {
            let e = default_engine();
            let (mut average, mut most) = (0.0, 0.0_f64);
            for now in 1..=700 {
                let n = shape(now, average);
                average = average * 0.9 + n as f64 / 10.0;
                send(&e, A, n);
                assert_eq!(e.tick(now).change, None, "{name} at {now}");
                most = most.max(shared(&e).2);
            }
            // (2 - 1/W) · source_share · T = 95 requests/s: far from raising level 1
            // (200) and from holding it (140).
            assert!(most < 95.0, "{name}: {most}");
            if name == "filling up its share" {
                assert!(most > 94.0, "the bound is tight: {most}");
                assert_eq!(e.source_level(A), 0);
            }
        }
    }

    #[test]
    fn a_source_cannot_hold_a_level_that_others_raised() {
        let e = default_engine();
        // 50 sources raise the shared level: 40 requests each in one second.
        for source in 100..150 {
            send(&e, source, 40);
        }
        assert_eq!(e.tick(1).change, Some(change(0, 1)));
        // They are gone, but one source floods on (and is refused): the shared level is
        // calm once the burst has left the window, and drops after the cooldown.
        for now in 2..=310 {
            send(&e, A, 1000);
            for _ in 0..1000 {
                e.record(Event::Challenged, A);
            }
            assert_eq!(e.tick(now).change, None, "{now}");
        }
        send(&e, A, 1000);
        assert_eq!(e.tick(311).change, Some(change(1, 0)));
        // The flooder keeps the level of its own.
        assert_eq!(e.source_level(A), 2);
        let s = e.snapshot();
        assert_eq!((s.rps, s.gated_per_sec), (1000.0, 900.0));
        assert_eq!((s.counted.rps, s.counted.gated_per_sec), (0.0, 0.0));
    }

    #[test]
    fn how_many_sources_it_takes_to_move_the_shared_level() {
        // The numbers in the documentation, for the default configuration. Every source
        // sends as much as it can without a level of its own: either steadily, or in the
        // shape that puts the most into one window (see above).
        #[derive(Clone, Copy, Debug, PartialEq)]
        enum Shape {
            Steady,
            Filling,
        }
        // Whether `n` sources raise the shared level, or hold it once it is raised.
        let moves = |n: u128, shape: Shape, hold: bool| {
            let e = default_engine();
            if hold {
                (100..150).for_each(|source| _ = send(&e, source, 40));
                assert_eq!(e.tick(1).change, Some(change(0, 1)));
            }
            let mut average = 0.0;
            for now in 2..=2000 {
                let each = match shape {
                    Shape::Steady => 49,
                    // Starts over every 100 s, when the average is gone.
                    Shape::Filling if now % 100 < 80 => 0,
                    Shape::Filling => ((49.95 - average * 0.9) * 10.0) as u64,
                };
                average = average * 0.9 + each as f64 / 10.0;
                for source in 0..n {
                    assert_eq!(send(&e, source, each), each);
                }
                e.tick(now);
                if !hold && e.level() > 0 {
                    return true;
                }
            }
            e.level() > 0
        };
        for (shape, hold, needed) in [
            (Shape::Filling, false, 3),
            (Shape::Steady, false, 5),
            (Shape::Filling, true, 2),
            (Shape::Steady, true, 3),
        ] {
            assert!(!moves(needed - 1, shape, hold), "{shape:?}, hold: {hold}");
            assert!(moves(needed, shape, hold), "{shape:?}, hold: {hold}");
        }
    }

    /// Runs `traffic(now)`, a list of `(source, requests)`, through an engine with the
    /// default configuration and through v0.1; returns the level changes of both, and
    /// the engine.
    #[allow(clippy::type_complexity)]
    fn compare(
        seconds: u64,
        traffic: impl Fn(u64) -> Vec<(u128, u64)>,
    ) -> (Vec<(u64, LevelChange)>, Vec<(u64, LevelChange)>, Engine) {
        let e = default_engine();
        let mut v01 = V01::new(&AdaptiveConfig::default(), 0);
        let (mut ours, mut old) = (Vec::new(), Vec::new());
        for now in 1..=seconds {
            for (source, n) in traffic(now) {
                send(&e, source, n);
                (0..n).for_each(|_| v01.record(Event::Request));
            }
            ours.extend(e.tick(now).change.map(|change| (now, change)));
            old.extend(v01.tick(now).map(|change| (now, change)));
        }
        (ours, old, e)
    }

    #[test]
    fn many_small_steady_sources_raise_the_level_as_before() {
        // 250 groups with 4 requests/s each: 1000 per second.
        let (ours, old, e) = compare(20, |_| (0..250).map(|source| (source, 4)).collect());
        assert_eq!(ours, [(2, change(0, 1)), (8, change(1, 2))]);
        assert_eq!(ours, old);
        assert_eq!(shared(&e), (2, 1000.0, 1000.0));
        assert_eq!(sources(&e), (250, 0));
    }

    #[test]
    fn many_small_bursting_sources_raise_the_level_as_before() {
        // 39 groups that send 320 requests in one second of every ten: 1248 per second
        // together, while no group's own average gets above 32 / (1 - 0.9^10) = 49.1.
        // Counted by a clip at 50 per second and group, they would be 195 per second.
        let at_once = |now: u64| match now % 10 {
            1 => (0..39).map(|source| (source, 320)).collect(),
            _ => Vec::new(),
        };
        let (ours, old, e) = compare(300, at_once);
        assert_eq!(ours, [(1, change(0, 2))]);
        assert_eq!(ours, old);
        assert_eq!(shared(&e), (2, 1248.0, 1248.0));
        assert_eq!(sources(&e), (39, 0));

        // The same with four groups in every second (three in the last).
        let in_turn = |now: u64| {
            (0..39)
                .filter(|source| source % 10 == now % 10)
                .map(|source| (u128::from(source), 320))
                .collect()
        };
        let (ours, old, e) = compare(300, in_turn);
        assert_eq!(ours, [(2, change(0, 1)), (7, change(1, 2))]);
        assert_eq!(ours, old);
        assert_eq!(shared(&e), (2, 1248.0, 1248.0));
        assert_eq!(sources(&e), (39, 0));
    }

    #[test]
    fn fresh_sources_that_burst_once_raise_the_level() {
        // Two new groups per second send 600 requests each, once. Every one of them has a
        // level of its own by the end of its second, but 499 of its requests got through,
        // and these count: 998 per second, so 99.8, 199.6 and 299.4 over the window after
        // one, two and three seconds, and 898.2 after nine.
        let fresh = |now: u64| {
            let first = u128::from(now) * 2;
            vec![(first, 600), (first + 1, 600)]
        };
        let (ours, old, e) = compare(60, fresh);
        assert_eq!(ours, [(3, change(0, 1)), (9, change(1, 2))]);
        assert_eq!(shared(&e), (2, 1200.0, 998.0));
        assert_eq!(sources(&e).1, 120);
        // v0.1 counts the 101 others as well and gets there a little earlier.
        assert_eq!(old, [(2, change(0, 1)), (7, change(1, 2))]);
    }

    #[test]
    fn several_floods_at_once_raise_the_shared_level_until_each_is_gated() {
        // Four groups that start to flood in the same second: 499 requests of each get
        // through, 199.6 per second over the window. A fifth one is too many.
        for (floods, expected) in [(4, None), (5, Some(change(0, 1)))] {
            let e = default_engine();
            for now in 1..=310 {
                (0..floods).for_each(|source| _ = send(&e, source, 1000));
                assert_eq!(e.tick(now).change, expected.filter(|_| now == 1), "{now}");
            }
            // From the second on that the gate of each of them is closed, nothing counts
            // any more: the shared level drops after its cooldown, theirs do not.
            (0..floods).for_each(|source| _ = send(&e, source, 1000));
            assert_eq!(e.tick(311).change, expected.map(|_| change(1, 0)));
            assert_eq!(
                sources(&e),
                (
                    usize::try_from(floods).unwrap(),
                    usize::try_from(floods).unwrap()
                )
            );
        }
    }

    #[test]
    fn sources_with_levels_of_their_own_do_not_add_up_however_many_there_are() {
        // The numbers in the documentation, for the default configuration. The engine hears
        // of a request before its token is looked at, so what such a source gets through with
        // tokens counts for nobody else, just like what is refused.
        const GROUPS: u64 = 40;
        let mut e = default_engine();
        let mut together = Engine::new(
            &AdaptiveConfig {
                source_share: None,
                ..AdaptiveConfig::default()
            },
            MAX_SOURCES,
            0,
        );
        for now in 1..=GROUPS * 10 + 50 {
            // One more group every ten seconds, so that their beginnings do not add up either.
            for source in 0..GROUPS.min(now.div_ceil(10)) {
                for engine in [&mut e, &mut together] {
                    send(engine, source.into(), 190);
                }
            }
            assert_eq!(e.tick(now).change, None, "{now}");
            together.tick(now);
        }
        assert_eq!(shared(&e), (0, 7600.0, 0.0));
        assert_eq!(sources(&e), (40, 40));
        assert!((0..GROUPS).all(|source| e.source_level(source.into()) == 1));
        // All traffic together is far above the threshold of level 2.
        assert_eq!(together.level(), 2);
        assert_eq!([e.bits_at(1), together.bits_at(2)], [16, 20]);
    }

    #[test]
    fn a_gated_source_comes_down_level_by_level_and_is_forgotten() {
        let e = default_engine();
        send(&e, A, 20_000);
        e.tick(1);
        assert_eq!(e.source_level(A), 2);
        // Nothing more: the average of 2000 falls below 0.7 · 200 after 26 more seconds.
        // Then every step takes its own cooldown of 300 s.
        let mut steps = Vec::new();
        let mut level = 2;
        for now in 2..=1000 {
            assert_eq!(e.tick(now), Tick::default(), "{now}");
            if e.source_level(A) != level {
                level = e.source_level(A);
                steps.push((now, level, e.tracked_sources()));
            }
        }
        // At level 0 and long idle, it is forgotten in the same tick.
        assert_eq!(steps, [(327, 1, 1), (628, 0, 0)]);

        // Traffic at 0.7 times its threshold or more keeps the level up; a little less
        // does not.
        for (rate, level) in [(36, 1), (34, 0)] {
            let e = default_engine();
            send(&e, A, 500);
            for now in 1..=1000 {
                e.tick(now);
                send(&e, A, rate);
            }
            assert_eq!(e.source_level(A), level, "{rate} requests/s");
        }
    }

    #[test]
    fn idle_sources_are_forgotten_after_about_two_windows() {
        let e = default_engine();
        send(&e, A, 1);
        send(&e, B, 400);
        // 0.1 · 0.9^k is below 1 / 80 from k = 20 on, and 40 · 0.9^k from k = 77 on.
        for now in 1..=20 {
            e.tick(now);
            assert_eq!(e.tracked_sources(), 2, "{now}");
        }
        e.tick(21);
        assert_eq!(e.tracked_sources(), 1);
        for now in 22..=77 {
            e.tick(now);
        }
        assert_eq!(e.tracked_sources(), 1);
        e.tick(78);
        assert_eq!(sources(&e), (0, 0));

        // Any event keeps a source, also one that raises nothing.
        for (event, tracked) in [
            (Event::UpstreamStatus(200), 0),
            (Event::UpstreamStatus(404), 1),
            (Event::Challenged, 1),
        ] {
            let e = default_engine();
            for now in 1..=100 {
                if now % 15 == 1 {
                    e.record(event, A);
                }
                e.tick(now);
            }
            assert_eq!(e.tracked_sources(), tracked, "{event:?}");
        }
    }

    #[test]
    fn a_full_table_counts_everyone_else_together() {
        let config = AdaptiveConfig::default();
        let e = Engine::new(&config, NonZeroUsize::new(10).unwrap(), 0);
        // 1000 groups send 2 requests and one 404 each: ten are tracked.
        for source in 0..1000 {
            assert_eq!(send(&e, source, 2), 2);
            send_404s(&e, source, 1);
        }
        assert_eq!(e.tracked_sources(), 10);
        // The shared level rises as in v0.1: 200 requests/s.
        assert_eq!(e.tick(1).change, Some(change(0, 1)));
        assert_eq!(shared(&e), (1, 200.0, 200.0));
        let s = e.snapshot();
        assert_eq!(s.counted.not_found_per_sec, 100.0);
        assert_eq!(
            s.sources,
            SourcesSnapshot {
                tracked: 10,
                gated: 0,
                untracked_hits: 990 * 3,
            }
        );
        // A group that is not in the table has no level of its own, whatever it sends,
        // and all of it counts; those in the table still have theirs.
        assert_eq!(send(&e, 999, 6000), 6000);
        // (Source 0 has an average of 0.2 by now, so there is room for 498 requests.)
        assert_eq!(send(&e, 0, 6000), 498);
        assert_eq!((e.source_level(999), e.source_level(0)), (0, 2));
        assert_eq!(e.tick(2).change, Some(change(1, 2)));

        // When the others are forgotten there is room again.
        for now in 3..=40 {
            e.tick(now);
        }
        assert_eq!(e.tracked_sources(), 1);
        assert_eq!(send(&e, 999, 6000), 499);
        assert_eq!(e.tracked_sources(), 2);
    }

    #[test]
    fn upstream_404s_and_refusals_of_a_source() {
        // The default table: 75 upstream 404s at once are 7.5 per second.
        let e = default_engine();
        send(&e, A, 80);
        send_404s(&e, A, 74);
        assert_eq!(e.source_level(A), 0);
        send_404s(&e, A, 6);
        assert_eq!(e.source_level(A), 1);
        e.tick(1);
        // The 75th 404 crossed the line, so 74 count.
        let s = e.snapshot();
        assert_eq!(
            (s.not_found_per_sec, s.counted.not_found_per_sec),
            (8.0, 7.4)
        );

        // A level with nothing but a 404 threshold: the source's refusals keep its own
        // level up (rule b) when the gate stops it from causing 404s.
        let e = engine(config(1, 5, 0.7, vec![lvl(16, None, Some(40.0))]), 0.25);
        send(&e, A, 20);
        send_404s(&e, A, 20);
        assert_eq!(e.source_level(A), 1);
        for now in 1..=100 {
            e.tick(now);
            send(&e, A, 8);
            for _ in 0..8 {
                e.record(Event::Challenged, A);
            }
        }
        assert_eq!((e.source_level(A), e.level()), (1, 0));
        for now in 101..=106 {
            e.tick(now);
        }
        assert_eq!(e.source_level(A), 1);
        e.tick(107);
        assert_eq!(sources(&e), (0, 0));
    }

    #[test]
    fn a_raised_level_starts_without_a_calm_time() {
        // A source gets level 1 at 20 upstream 404s/s and level 2 at 20 requests/s.
        let table = vec![lvl(16, None, Some(40.0)), lvl(20, Some(40.0), None)];
        let e = engine(config(10, 30, 0.7, table), 0.5);
        send_404s(&e, A, 200);
        assert_eq!(e.source_level(A), 1);
        // 19 requests/s do not matter for level 1, which is calm from tick 5 on.
        for now in 1..=34 {
            assert_eq!(send(&e, A, 19), 0);
            e.tick(now);
        }
        assert_eq!(e.source_level(A), 1);
        // A moment before that cooldown ends (at 35), the source reaches level 2, and
        // the next tick is 20 s late, so that it finds the average calm for level 2: the
        // level must hold for a cooldown of its own.
        send(&e, A, 60);
        assert_eq!(e.source_level(A), 2);
        for now in 54..=83 {
            e.tick(now);
            assert_eq!(e.source_level(A), 2, "{now}");
        }
        e.tick(84);
        assert_eq!(e.source_level(A), 1);
    }

    #[test]
    fn late_ticks_and_gaps_decay_the_averages() {
        let e = default_engine();
        send(&e, A, 490);
        send(&e, B, 490);
        e.tick(1);
        // Eleven seconds pass before the next tick. Recording cannot know that and takes
        // A over the line (49 · 0.9 + 6 = 50.1); the average then says 49 · 0.9^11 + 6.
        assert_eq!(send(&e, A, 60), 58);
        e.tick(12);
        assert_eq!(e.source_level(A), 1);
        let average = 49.0 * 0.9_f64.powi(11);
        // B: that much is left of its average, and there is room for the rest of 50.
        let room = ((50.0 - average * 0.9) * 10.0).ceil() as u64 - 1;
        assert_eq!(send(&e, B, 1000), room);
        // `now` that does not advance changes nothing, and an endless gap no less.
        let before = e.snapshot();
        assert_eq!((e.tick(12), e.tick(3)), (Tick::default(), Tick::default()));
        assert_eq!(e.snapshot(), before);
        e.tick(u64::MAX);
        assert_eq!(e.snapshot().rps, 100.0);
        assert_eq!(send(&e, 3, 1000), 499);

        // The same with a window of one second, which remembers nothing.
        let e = engine(config(1, 5, 0.7, vec![lvl(16, Some(40.0), None)]), 0.25);
        for now in [1, 2, 9, 1000, u64::MAX] {
            assert_eq!(send(&e, A, 9), 9, "{now}");
            e.tick(now);
        }
        assert_eq!(e.tracked_sources(), 1);
        assert_eq!(send(&e, A, 10), 9);
    }

    #[test]
    fn a_threshold_of_one_event_gates_at_once_and_never_counts() {
        // `source_share · T · W` is 1: every first 404 crosses its group's line. The rule is
        // the same as for any other threshold, but this low nothing is ever counted, so
        // that a scan from ever new groups does not raise the shared level, as it would
        // have in v0.1 (documented in `docs/CONFIG.md`).
        let table = vec![lvl(16, Some(200.0), Some(0.4))];
        let e = engine(config(10, 300, 0.7, table.clone()), 0.25);
        let mut v01 = V01::new(&config(10, 300, 0.7, table), 0);
        for source in 0..100 {
            assert_eq!(send(&e, source, 1), 1);
            send_404s(&e, source, 1);
            assert_eq!(e.source_level(source), 1);
            v01.record(Event::UpstreamStatus(404));
        }
        assert_eq!(e.tick(1).change, None);
        let s = e.snapshot();
        assert_eq!(
            (s.not_found_per_sec, s.counted.not_found_per_sec),
            (10.0, 0.0)
        );
        assert_eq!(v01.tick(1), Some(change(0, 1)));

        // With requests, that means that every group is challenged from the first on.
        let e = engine(config(10, 300, 0.7, vec![lvl(16, Some(0.4), None)]), 0.25);
        assert_eq!((send(&e, A, 5), send(&e, B, 5)), (0, 0));
    }

    #[test]
    fn newly_gated_sources_are_reported_once_with_the_busiest_as_examples() {
        let e = default_engine();
        let rates = [700, 3000, 499, 900, 5000, 800];
        for (source, n) in (10..).zip(rates) {
            send(&e, source, n);
        }
        send_404s(&e, 13, 20);
        let tick = e.tick(1);
        assert_eq!(tick.newly_gated.count, 5);
        let example = |source, level, rps, not_found_per_sec| GatedSource {
            source,
            level,
            rps,
            not_found_per_sec,
        };
        assert_eq!(
            tick.newly_gated.examples,
            [
                example(14, 2, 500.0, 0.0),
                example(11, 2, 300.0, 0.0),
                example(13, 1, 90.0, 2.0),
            ]
        );
        // Neither still being gated nor another level is news.
        send(&e, 10, 5000);
        assert_eq!(e.source_level(10), 2);
        assert_eq!(e.tick(2), Tick::default());
        assert_eq!(sources(&e), (6, 5));
        // Getting a level again is, after having lost it.
        for now in 3..=1000 {
            assert_eq!(e.tick(now).newly_gated, NewlyGated::default());
        }
        assert_eq!(sources(&e), (0, 0));
        send(&e, 10, 500);
        assert_eq!(
            e.tick(1001).newly_gated.examples,
            [example(10, 1, 50.0, 0.0)]
        );
    }

    #[test]
    fn memory_is_given_back_after_an_attack() {
        let config = AdaptiveConfig::default();
        let e = Engine::new(&config, NonZeroUsize::new(20_000).unwrap(), 0);
        for source in 0..30_000 {
            e.record_request(source);
        }
        assert_eq!(e.tracked_sources(), 20_000);
        let capacity = || e.sources.as_ref().unwrap().table.capacity();
        assert!(capacity() >= 20_000);
        for now in 1..=21 {
            send(&e, 1, 1);
            e.tick(now);
        }
        assert_eq!(e.tracked_sources(), 1);
        assert!(capacity() < 1000, "{}", capacity());
        // The table is usable as before.
        assert_eq!(send(&e, 5, 1000), 499);
        assert_eq!(sources(&e).0, 2);
    }

    #[test]
    fn out_of_range_source_shares_do_not_panic() {
        // Not above 0 (or not a number): as without one. Above 0.5: as 0.5.
        for (share, let_through) in [
            (0.0, 3000),
            (-1.0, 3000),
            (f64::NAN, 3000),
            (f64::NEG_INFINITY, 3000),
            (0.5, 999),
            (0.7, 999),
            (f64::INFINITY, 999),
        ] {
            let e = engine(AdaptiveConfig::default(), share);
            assert_eq!(send(&e, A, 3000), let_through, "{share}");
        }
    }

    proptest! {
        /// Whatever one source does, and whatever the table: the shared level stays at 0,
        /// and the counted rates stay below `(2 - 1/W) · source_share · T`.
        #[test]
        fn one_source_alone_never_raises_the_shared_level(
            config in arb_config((0.01f64..=0.5).prop_map(Some)),
            steps in arb_steps(1, 200),
        ) {
            let e = Engine::new(&config, MAX_SOURCES, 0);
            let w = config.window.as_secs_f64();
            let bound = |threshold: fn(&crate::config::Level) -> Option<f64>| {
                let lowest = config.levels.iter().filter_map(threshold).fold(f64::INFINITY, f64::min);
                (2.0 - 1.0 / w) * config.source_share.unwrap() * lowest
            };
            let (rps, not_found) = (bound(|l| l.rps), bound(|l| l.not_found_per_sec));
            let mut now = 0;
            for (advance, events) in steps {
                for (source, event, count) in events {
                    (0..count).for_each(|_| e.record(event, source));
                }
                now += advance;
                prop_assert_eq!(e.tick(now).change, None);
                let counted = e.snapshot().counted;
                prop_assert!(counted.rps < rps, "{} of {}", counted.rps, rps);
                prop_assert!(counted.not_found_per_sec < not_found);
            }
        }

        /// As long as no source has a level of its own, the engine is that of v0.1.
        #[test]
        fn sources_below_their_threshold_change_nothing(
            config in arb_config((0.2f64..=0.5).prop_map(Some)),
            steps in arb_steps(30, 4),
        ) {
            let e = Engine::new(&config, MAX_SOURCES, 0);
            let mut v01 = V01::new(&config, 0);
            let mut now = 0;
            for (advance, events) in steps {
                for (source, event, count) in events {
                    for _ in 0..count {
                        e.record(event, source);
                        if e.source_level(source) > 0 {
                            return Ok(());
                        }
                        v01.record(event);
                    }
                }
                now += advance;
                let expected = Tick { change: v01.tick(now), ..Tick::default() };
                prop_assert_eq!(e.tick(now), expected);
                let s = e.snapshot();
                prop_assert_eq!([s.rps, s.not_found_per_sec, s.gated_per_sec], v01.rates());
                prop_assert_eq!([s.rps, s.not_found_per_sec], [s.counted.rps, s.counted.not_found_per_sec]);
                prop_assert_eq!(s.calm_for_secs, v01.calm_for_secs());
            }
        }

        /// Several sources and a table that may be too small for them: after every event
        /// and every tick, the engine agrees with its description in every level, and the
        /// shared level counts exactly the requests that were let through.
        #[test]
        fn the_engine_is_what_its_description_says(
            config in arb_config((0.01f64..=0.5).prop_map(Some)),
            steps in arb_steps(6, 60),
            max_sources in 1usize..=7,
        ) {
            let e = Engine::new(&config, NonZeroUsize::new(max_sources).unwrap(), 50);
            let mut reference = Reference::new(&config, max_sources, 50);
            let mut let_through = V01::new(&config, 50);
            let mut now = 50;
            for (advance, events) in steps {
                for (source, event, count) in events {
                    for _ in 0..count {
                        reference.record(event, source);
                        let level = if event == Event::Request {
                            e.record_request(source)
                        } else {
                            e.record(event, source);
                            e.source_level(source)
                        };
                        prop_assert_eq!(level, reference.source_level(source));
                        if level == 0 {
                            let_through.record(event);
                        }
                    }
                }
                now += advance;
                let tick = e.tick(now);
                prop_assert_eq!((tick.change, tick.newly_gated.count), reference.tick(now));
                let_through.tick(now);

                let s = e.snapshot();
                for source in 0..6 {
                    prop_assert_eq!(e.source_level(source), reference.source_level(source));
                }
                prop_assert_eq!(s.sources, SourcesSnapshot {
                    tracked: reference.tracked(),
                    gated: reference.gated(),
                    untracked_hits: reference.untracked_hits,
                });
                prop_assert!(s.sources.tracked <= max_sources);
                prop_assert_eq!((e.level(), s.level), (reference.shared.level(), let_through.level()));
                prop_assert_eq!(s.calm_for_secs, reference.shared.calm_for_secs());
                let c = s.counted;
                prop_assert_eq!([c.rps, c.not_found_per_sec, c.gated_per_sec], reference.shared.rates());
                prop_assert_eq!([c.rps, c.not_found_per_sec, c.gated_per_sec], let_through.rates());
                prop_assert_eq!([s.rps, s.not_found_per_sec, s.gated_per_sec], reference.total.rates());
            }
        }
    }

    #[test]
    fn overlapping_requests_of_one_source_are_gated_and_counted_exactly() {
        const THREADS: u64 = 8;
        const PER_THREAD: u64 = 20_000;
        // A source gets level 1 with its 50 000th request; no tick meanwhile.
        let e = engine(
            config(10, 300, 0.7, vec![lvl(16, Some(10_000.0), None)]),
            0.5,
        );
        let let_through: u64 = std::thread::scope(|s| {
            let threads: Vec<_> = (0..THREADS)
                .map(|_| s.spawn(|| send(&e, A, PER_THREAD)))
                .collect();
            threads.into_iter().map(|t| t.join().unwrap()).sum()
        });
        // Overlapping requests may see each other and be stopped a few too early.
        assert!(let_through <= 49_999, "{let_through}");
        assert!(let_through > 49_999 - THREADS, "{let_through}");
        assert_eq!(e.tick(1).change, None);
        let s = e.snapshot();
        assert_eq!(s.rps, (THREADS * PER_THREAD) as f64 / 10.0);
        assert_eq!(s.counted.rps, let_through as f64 / 10.0);
        assert_eq!(s.sources.gated, 1);
    }

    #[test]
    fn a_source_that_several_requests_insert_at_once_takes_one_place() {
        const THREADS: u32 = 8;
        const ROUNDS: u128 = 400;
        const NEW: u128 = 25;
        let sources = ROUNDS * NEW;
        let max = NonZeroUsize::new(usize::try_from(sources).unwrap()).unwrap();
        let e = Engine::new(&AdaptiveConfig::default(), max, 0);
        // All threads send the first request of the same new sources at the same time.
        let round = Barrier::new(usize::try_from(THREADS).unwrap());
        std::thread::scope(|s| {
            for _ in 0..THREADS {
                s.spawn(|| {
                    for first in (0..sources).step_by(usize::try_from(NEW).unwrap()) {
                        round.wait();
                        (first..first + NEW).for_each(|source| _ = e.record_request(source));
                    }
                });
            }
        });
        // Every source has one entry and occupies one place.
        assert_eq!(e.sources.as_ref().unwrap().table.len(), max.get());
        assert_eq!(e.tracked_sources(), max.get());
        assert_eq!(e.tick(1).change, Some(change(0, 2)));
        assert_eq!(
            e.snapshot().rps,
            f64::from(THREADS) * max.get() as f64 / 10.0
        );
    }

    #[test]
    fn concurrent_ticks_lose_no_event_and_no_level() {
        const THREADS: u128 = 4;
        const PER_THREAD: u64 = 30_000;
        const MAX: usize = 50;
        // Windows of 300 s outlast every tick of the test, so the final rates must account
        // for every event. A source gets a level with its 60th request within a tick or a
        // few more over several, and keeps it: the cooldown is long.
        let table = vec![lvl(16, Some(0.8), None), lvl(20, Some(8.0), None)];
        let config = AdaptiveConfig {
            source_share: Some(0.25),
            ..config(300, 100_000, 0.7, table)
        };
        let e = Engine::new(&config, NonZeroUsize::new(MAX).unwrap(), 0);
        let done = AtomicBool::new(false);
        let progress = AtomicU64::new(0);
        let let_through: u64 = std::thread::scope(|s| {
            let recorders: Vec<_> = (0..THREADS)
                .map(|thread| {
                    let (e, progress) = (&e, &progress);
                    s.spawn(move || {
                        let mut let_through = 0;
                        // Sources 0 to 9 belong to every thread; the others come and go,
                        // more of them than the table holds.
                        let mut levels = [0; 10];
                        for i in 0..PER_THREAD {
                            let source = u128::from(i % 13);
                            if let Some(seen) = levels.get_mut(usize::try_from(source).unwrap()) {
                                let level = e.record_request(source);
                                assert!(level >= *seen, "a level was lost: {seen} -> {level}");
                                *seen = level;
                                let_through += u64::from(level == 0);
                            } else {
                                let source = 1000 + (thread << 32) + u128::from(i);
                                let_through += u64::from(e.record_request(source) == 0);
                            }
                            if i % 100 == 99 {
                                progress.fetch_add(1, Ordering::Relaxed);
                            }
                        }
                        let_through
                    })
                })
                .collect();
            // Two tickers and a reader; at most 4 · 30 000 / 100 / 6 + 1 = 201 ticks.
            for _ in 0..2 {
                s.spawn(|| {
                    while !done.load(Ordering::Relaxed) {
                        e.tick(progress.load(Ordering::Relaxed) / 6 + 1);
                        std::thread::yield_now();
                    }
                });
            }
            s.spawn(|| {
                while !done.load(Ordering::Relaxed) {
                    assert!(e.tracked_sources() <= MAX);
                    let s = e.snapshot();
                    assert!(s.sources.gated <= 10 && s.counted.rps <= s.rps);
                    std::thread::yield_now();
                }
            });
            let let_through = recorders.into_iter().map(|r| r.join().unwrap()).sum();
            done.store(true, Ordering::Relaxed);
            let_through
        });
        e.tick(250);
        let s = e.snapshot();
        let total = u64::try_from(THREADS).unwrap() * PER_THREAD;
        assert_eq!(s.rps, total as f64 / 300.0);
        assert_eq!(s.counted.rps, let_through as f64 / 300.0);
        assert!(s.sources.untracked_hits > 0);
        // Exactly the entries of the table are accounted for.
        assert_eq!(s.sources.tracked, e.sources.as_ref().unwrap().table.len());
        for source in 0..10 {
            assert!(e.source_level(source) > 0, "{source}");
        }
    }
}
