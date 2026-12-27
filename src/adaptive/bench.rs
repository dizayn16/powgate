//! Only for tests: measurements to run by hand, in a release build:
//!
//! ```sh
//! cargo test --release --lib --locked -- --ignored --nocapture --test-threads 1 bench
//! ```
//!
//! The variants of a comparison take turns within every round, so that whatever else
//! the machine is doing meets all of them. Results are medians with the range.

use std::hint::black_box;
use std::num::NonZeroUsize;
use std::sync::Barrier;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use super::Engine;
use super::tests::{config, lvl};
use crate::config::AdaptiveConfig;

const ROUNDS: usize = 11;

/// The shape of the default table. With `scale` 1 a source gets a level with its 500th
/// request; with a huge one everybody stays at level 0.
fn table(source_share: Option<f64>, scale: f64) -> AdaptiveConfig {
    let levels = vec![
        lvl(16, Some(200.0 * scale), Some(30.0 * scale)),
        lvl(20, Some(800.0 * scale), None),
    ];
    AdaptiveConfig {
        source_share,
        ..config(10, 300, 0.7, levels)
    }
}

fn new_engine(config: &AdaptiveConfig, max_sources: usize) -> Engine {
    Engine::new(config, NonZeroUsize::new(max_sources).unwrap(), 0)
}

/// `median (min to max)`.
fn summary(mut values: Vec<f64>) -> String {
    values.sort_by(f64::total_cmp);
    let (first, last) = (values[0], values[values.len() - 1]);
    let median = values[values.len() / 2];
    format!("{median:8.1} ({first:.1} to {last:.1})")
}

/// Nanoseconds that one `record_request` takes a thread, while `threads` threads send
/// requests of `sources` sources in a scattered order.
fn ns_per_request(engine: &Engine, sources: u64, threads: u64, per_thread: u64) -> f64 {
    let start = Barrier::new(usize::try_from(threads).unwrap());
    let elapsed: Duration = std::thread::scope(|s| {
        let threads: Vec<_> = (0..threads)
            .map(|thread| {
                let start = &start;
                s.spawn(move || {
                    let mut x = thread.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1;
                    start.wait();
                    let started = Instant::now();
                    for _ in 0..per_thread {
                        x = x.wrapping_mul(0x5851_F42D_4C95_7F2D).wrapping_add(1);
                        // Keys as of IPv4 /24s.
                        let source = 0xFFFF_0000_0000 | u128::from((x >> 32) % sources) << 8;
                        black_box(engine.record_request(source));
                    }
                    started.elapsed()
                })
            })
            .collect();
        threads.into_iter().map(|t| t.join().unwrap()).sum()
    });
    elapsed.as_nanos() as f64 / (threads * per_thread) as f64
}

#[test]
#[ignore = "a measurement"]
fn bench_record() {
    println!("record_request, ns per call and thread: median (min to max) of {ROUNDS} rounds");
    for (sources, name) in [(1, "1 source"), (100_000, "100 000 sources")] {
        for threads in [1, 2, 4, 8] {
            let per_thread = 2_000_000 / threads;
            let mut variants = vec![
                ("v0.1 (source_share: null)", table(None, 1e9), Vec::new()),
                ("level 0", table(Some(0.25), 1e9), Vec::new()),
            ];
            if sources == 1 {
                variants.push(("gated on its own", table(Some(0.25), 1.0), Vec::new()));
            }
            for round in 0..ROUNDS {
                for i in 0..variants.len() {
                    let index = (round + i) % variants.len();
                    let (_, config, results) = &mut variants[index];
                    let engine = new_engine(config, 200_000);
                    // Fill the table first.
                    ns_per_request(&engine, sources, 1, 10 * sources);
                    engine.tick(1);
                    results.push(ns_per_request(&engine, sources, threads, per_thread));
                }
            }
            for (variant, _, results) in variants {
                println!(
                    "{name:>16}, {threads} threads, {variant:<26} {}",
                    summary(results)
                );
            }
        }
    }
    // A flood from more sources than the table holds: most requests find it full.
    let mut results = Vec::new();
    for _ in 0..ROUNDS {
        let engine = new_engine(&table(Some(0.25), 1e9), 1_000);
        ns_per_request(&engine, 1_000, 1, 10_000);
        results.push(ns_per_request(&engine, 10_000_000, 1, 2_000_000));
    }
    println!(
        "     full table, 1 threads, {:<26} {}",
        "level 0",
        summary(results)
    );
    // Every request comes from a source that is new.
    let mut results = Vec::new();
    for _ in 0..ROUNDS {
        let engine = new_engine(&table(Some(0.25), 1e9), 1_000_000);
        let started = Instant::now();
        for source in 0..200_000 {
            black_box(engine.record_request(source));
        }
        results.push(started.elapsed().as_nanos() as f64 / 200_000.0);
    }
    println!(
        "    new sources, 1 threads, {:<26} {}",
        "level 0",
        summary(results)
    );
}

/// Milliseconds.
fn time(work: impl FnOnce()) -> f64 {
    let started = Instant::now();
    work();
    started.elapsed().as_secs_f64() * 1e3
}

#[test]
#[ignore = "a measurement"]
fn bench_tick() {
    println!("tick, ms: median (min to max)");
    for sources in [1_000, 100_000, 1_000_000] {
        let everyone = |engine: &Engine| {
            for source in 0..sources {
                engine.record_request(source);
            }
        };
        let size = usize::try_from(sources).unwrap();
        // Everyone has sent something since the last tick, and has no level.
        let engine = new_engine(&table(Some(0.25), 1e9), size);
        let results = (1..=20).map(|now| {
            everyone(&engine);
            time(|| _ = engine.tick(now))
        });
        println!(
            "{sources:>8} sources, active             {}",
            summary(results.collect())
        );
        // Nobody has: the averages decay, nobody is forgotten yet.
        let results = (21..=35).map(|now| time(|| _ = engine.tick(now)));
        println!(
            "{sources:>8} sources, silent             {}",
            summary(results.collect())
        );
        assert_eq!(engine.tracked_sources(), size);
        // Everyone gets a level with one request, in the same tick.
        let results = (0..5).map(|_| {
            let engine = new_engine(&table(Some(0.25), 1e-4), size);
            everyone(&engine);
            time(|| assert_eq!(engine.tick(1).newly_gated.count, size))
        });
        println!(
            "{sources:>8} sources, all newly gated    {}",
            summary(results.collect())
        );
        // Everyone is forgotten in the same tick, and the table shrinks.
        let results = (0..5).map(|_| {
            let engine = new_engine(&table(Some(0.25), 1e9), size);
            everyone(&engine);
            engine.tick(1);
            let ms = time(|| _ = engine.tick(100));
            assert_eq!(engine.tracked_sources(), 0);
            ms
        });
        println!(
            "{sources:>8} sources, all forgotten      {}",
            summary(results.collect())
        );
    }
}

#[test]
#[ignore = "a measurement"]
fn bench_tick_next_to_requests() {
    const SOURCES: u128 = 100_000;
    let engine = new_engine(&table(Some(0.25), 1e9), 200_000);
    (0..SOURCES).for_each(|source| _ = engine.record_request(source));
    let done = AtomicBool::new(false);
    let (ticks, mut waits) = std::thread::scope(|s| {
        // Four threads of requests at about 100 000 per second each; the longest calls.
        let recorders: Vec<_> = (0..4u64)
            .map(|thread| {
                let (engine, done) = (&engine, &done);
                s.spawn(move || {
                    let mut waits = Vec::new();
                    let mut x = thread | 1;
                    while !done.load(Ordering::Relaxed) {
                        x = x.wrapping_mul(0x5851_F42D_4C95_7F2D).wrapping_add(1);
                        let source = u128::from(x >> 32) % SOURCES;
                        let started = Instant::now();
                        black_box(engine.record_request(source));
                        waits.push(started.elapsed().as_nanos() as f64 / 1e3);
                        while started.elapsed() < Duration::from_micros(10) {
                            std::hint::spin_loop();
                        }
                    }
                    waits
                })
            })
            .collect();
        // Ticks far more often than once per second, to meet the requests.
        let ticks: Vec<f64> = (1..=300)
            .map(|now| {
                std::thread::sleep(Duration::from_millis(10));
                time(|| _ = engine.tick(now))
            })
            .collect();
        done.store(true, Ordering::Relaxed);
        let waits: Vec<f64> = recorders
            .into_iter()
            .flat_map(|r| r.join().unwrap())
            .collect();
        (ticks, waits)
    });
    waits.sort_by(f64::total_cmp);
    let at = |q: f64| waits[(q * (waits.len() - 1) as f64) as usize];
    println!("100 000 sources, 300 ticks at 100 per second next to 4 recording threads");
    println!("  tick, ms:            {}", summary(ticks));
    println!(
        "  record_request, µs:  p50 {:.2}, p99 {:.2}, p99.9 {:.2}, p99.99 {:.2}, max {:.1} of {}",
        at(0.5),
        at(0.99),
        at(0.999),
        at(0.9999),
        at(1.0),
        waits.len()
    );
}
