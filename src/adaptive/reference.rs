//! Only for tests: the engine a second time, written from its documentation with the
//! plainest data structures and for one thread. The property tests compare the engine
//! with it, event by event.

use std::collections::{HashMap, VecDeque};

use super::{Event, LevelChange};
use crate::config::{AdaptiveConfig, Level};

/// Requests, upstream 404s and challenged requests.
type Metrics<T> = [T; 3];

/// The index of `event` in [`Metrics`].
fn metric(event: Event) -> Option<usize> {
    match event {
        Event::Request => Some(0),
        Event::UpstreamStatus(404) => Some(1),
        Event::UpstreamStatus(_) => None,
        Event::Challenged => Some(2),
    }
}

/// The highest level that `rps` or `nf` triggers, or 0.
fn triggered(levels: &[Level], rps: f64, nf: f64) -> u8 {
    let reached = |rate: f64, threshold: Option<f64>| threshold.is_some_and(|t| rate >= t);
    levels
        .iter()
        .rposition(|l| reached(rps, l.rps) || reached(nf, l.not_found_per_sec))
        .map_or(0, |index| u8::try_from(index + 1).unwrap())
}

/// A level and since when it has been calm.
#[derive(Clone, Copy, Default)]
struct Position {
    level: u8,
    calm_since: Option<u64>,
}

impl Position {
    /// What a tick does to a level.
    fn tick(&mut self, config: &AdaptiveConfig, [rps, nf, gated]: Metrics<f64>, now: u64) {
        let target = triggered(&config.levels, rps, nf);
        if target > self.level {
            *self = Position {
                level: target,
                calm_since: None,
            };
        } else if self.level > 0 {
            let level = config.levels[usize::from(self.level) - 1];
            let h = config.hysteresis;
            let thresholds = [level.rps, level.not_found_per_sec];
            let largest = thresholds.into_iter().flatten().fold(0.0, f64::max);
            let calm = level.rps.is_none_or(|t| rps < h * t)
                && level.not_found_per_sec.is_none_or(|t| nf < h * t)
                && gated < h * largest;
            self.calm_since = calm.then(|| self.calm_since.unwrap_or(now));
            if let Some(since) = self.calm_since
                && now - since >= config.cooldown.as_secs()
            {
                self.level -= 1;
                self.calm_since = None;
            }
        }
    }
}

/// The engine of powgate v0.1, which measured all traffic together. Nothing may have
/// changed without a `source_share`, and as long as no source has a level of its own.
pub(super) struct V01 {
    config: AdaptiveConfig,
    /// The closed one-second buckets, oldest first; `window` of them.
    buckets: VecDeque<Metrics<u64>>,
    open: Metrics<u64>,
    position: Position,
    last_tick: u64,
}

impl V01 {
    pub(super) fn new(config: &AdaptiveConfig, now: u64) -> V01 {
        let window = usize::try_from(config.window.as_secs()).unwrap();
        V01 {
            config: config.clone(),
            buckets: VecDeque::from(vec![[0; 3]; window]),
            open: [0; 3],
            position: Position::default(),
            last_tick: now,
        }
    }

    pub(super) fn record(&mut self, event: Event) {
        if let Some(metric) = metric(event) {
            self.open[metric] += 1;
        }
    }

    pub(super) fn tick(&mut self, now: u64) -> Option<LevelChange> {
        if now <= self.last_tick {
            return None;
        }
        let skipped = (now - self.last_tick - 1).min(self.buckets.len() as u64);
        self.last_tick = now;
        for bucket in (0..skipped)
            .map(|_| [0; 3])
            .chain([std::mem::take(&mut self.open)])
        {
            self.buckets.pop_front();
            self.buckets.push_back(bucket);
        }
        let (from, rates) = (self.level(), self.rates());
        self.position.tick(&self.config, rates, now);
        let to = self.level();
        (from != to).then_some(LevelChange { from, to })
    }

    pub(super) fn level(&self) -> u8 {
        self.position.level
    }

    /// Requests, upstream 404s and challenged requests per second over the window.
    pub(super) fn rates(&self) -> Metrics<f64> {
        [0, 1, 2].map(|metric| {
            let sum: u64 = self.buckets.iter().map(|bucket| bucket[metric]).sum();
            sum as f64 / self.config.window.as_secs_f64()
        })
    }

    pub(super) fn calm_for_secs(&self) -> Option<u64> {
        self.position.calm_since.map(|since| self.last_tick - since)
    }
}

#[derive(Clone, Copy, Default)]
struct Source {
    open: Metrics<u64>,
    average: Metrics<f64>,
    position: Position,
    /// Whether it had a level of its own after the last tick.
    was_gated: bool,
}

/// The engine with a `source_share`.
pub(super) struct Reference {
    /// The configuration with every threshold multiplied by `source_share`.
    scaled: AdaptiveConfig,
    max_sources: usize,
    sources: HashMap<u128, Source>,
    /// The shared level: v0.1, told only what counts.
    pub(super) shared: V01,
    /// v0.1, told everything (for the total rates only).
    pub(super) total: V01,
    pub(super) untracked_hits: u64,
    last_tick: u64,
}

impl Reference {
    pub(super) fn new(config: &AdaptiveConfig, max_sources: usize, now: u64) -> Reference {
        let share = config.source_share.unwrap();
        let mut scaled = config.clone();
        for level in &mut scaled.levels {
            level.rps = level.rps.map(|t| t * share);
            level.not_found_per_sec = level.not_found_per_sec.map(|t| t * share);
        }
        Reference {
            scaled,
            max_sources,
            sources: HashMap::new(),
            shared: V01::new(config, now),
            total: V01::new(config, now),
            untracked_hits: 0,
            last_tick: now,
        }
    }

    pub(super) fn record(&mut self, event: Event, source: u128) {
        let Some(metric) = metric(event) else { return };
        self.total.record(event);
        if !self.sources.contains_key(&source) && self.sources.len() >= self.max_sources {
            self.untracked_hits += 1;
            self.shared.record(event);
            return;
        }
        let w = self.scaled.window.as_secs_f64();
        let source = self.sources.entry(source).or_default();
        source.open[metric] += 1;
        let [rps, nf] =
            [0, 1].map(|m| source.average[m] * (1.0 - 1.0 / w) + source.open[m] as f64 / w);
        let instant = triggered(&self.scaled.levels, rps, nf);
        if instant > source.position.level {
            source.position = Position {
                level: instant,
                calm_since: None,
            };
        }
        if source.position.level == 0 {
            self.shared.record(event);
        }
    }

    /// Returns the change of the shared level and how many sources got a level.
    pub(super) fn tick(&mut self, now: u64) -> (Option<LevelChange>, usize) {
        if now <= self.last_tick {
            return (None, 0);
        }
        let w = self.scaled.window.as_secs_f64();
        let d = 1.0 - 1.0 / w;
        let skipped = d.powf((now - self.last_tick - 1) as f64);
        self.last_tick = now;
        let mut newly_gated = 0;
        for source in self.sources.values_mut() {
            for metric in 0..3 {
                source.average[metric] =
                    source.average[metric] * skipped * d + source.open[metric] as f64 / w;
            }
            source.open = [0; 3];
            source.position.tick(&self.scaled, source.average, now);
            let is_gated = source.position.level > 0;
            newly_gated += usize::from(is_gated && !source.was_gated);
            source.was_gated = is_gated;
        }
        self.sources.retain(|_, source| {
            source.was_gated || source.average.iter().any(|a| *a >= 1.0 / (8.0 * w))
        });
        self.total.tick(now);
        (self.shared.tick(now), newly_gated)
    }

    pub(super) fn source_level(&self, source: u128) -> u8 {
        self.sources.get(&source).map_or(0, |s| s.position.level)
    }

    pub(super) fn tracked(&self) -> usize {
        self.sources.len()
    }

    pub(super) fn gated(&self) -> usize {
        self.sources.values().filter(|s| s.was_gated).count()
    }
}
