//! Concurrency caps: inbound connections (`limits.max_connections`, for `listen` and for
//! `forward_auth.listen` each), requests in flight per IP block
//! (`limits.per_block_in_flight`: those that are forwarded, and submissions to the verify
//! endpoint) and upgraded connections (`limits.max_tunnels`, `limits.per_block_tunnels`).
//!
//! Every cap hands out a guard that releases its place when dropped, so a place is
//! held exactly as long as whatever owns the guard (a connection task, a response
//! body, a tunnel task).

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use dashmap::DashMap;
use dashmap::mapref::entry::Entry;
use tokio::sync::{OwnedSemaphorePermit, Semaphore};

use crate::config::LimitsConfig;

/// Counts what each IP block holds of one resource and refuses more than `max`.
///
/// Only blocks that hold something have an entry, so the map never has more
/// entries than places are held in total (which the connection cap bounds).
#[derive(Debug)]
pub(crate) struct BlockCounter {
    max: usize,
    counts: DashMap<u128, usize>,
    /// Places held over every block.
    total: AtomicUsize,
}

impl BlockCounter {
    pub(crate) fn new(max: usize) -> Arc<BlockCounter> {
        Arc::new(BlockCounter {
            max,
            counts: DashMap::new(),
            total: AtomicUsize::new(0),
        })
    }

    /// A place for `block`, or `None` if the block already holds `max`.
    pub(crate) fn try_acquire(self: &Arc<Self>, block: u128) -> Option<BlockSlot> {
        {
            // The entry guard locks one shard; it is released at the end of this
            // scope, before anything else touches the map.
            let mut count = self.counts.entry(block).or_insert(0);
            if *count >= self.max {
                return None;
            }
            *count += 1;
        }
        self.total.fetch_add(1, Ordering::Relaxed);
        Some(BlockSlot {
            counter: Arc::clone(self),
            block,
        })
    }

    /// Places held over every block.
    pub(crate) fn total(&self) -> usize {
        self.total.load(Ordering::Relaxed)
    }

    /// Blocks that hold at least one place.
    pub(crate) fn blocks(&self) -> usize {
        self.counts.len()
    }
}

/// One place of an IP block in a [`BlockCounter`]; released on drop.
#[derive(Debug)]
pub(crate) struct BlockSlot {
    counter: Arc<BlockCounter>,
    block: u128,
}

impl Drop for BlockSlot {
    fn drop(&mut self) {
        let counter = &self.counter;
        if let Entry::Occupied(mut count) = counter.counts.entry(self.block) {
            if *count.get() <= 1 {
                count.remove();
            } else {
                *count.get_mut() -= 1;
            }
        }
        counter.total.fetch_sub(1, Ordering::Relaxed);
    }
}

/// A place for one upgraded connection: one of `limits.max_tunnels` and one of
/// the IP block's `limits.per_block_tunnels`.
#[derive(Debug)]
pub(crate) struct TunnelSlot {
    _global: OwnedSemaphorePermit,
    _block: BlockSlot,
}

/// An accepted connection's place under `limits.max_connections`; released when
/// the connection (and its tunnel, if it was upgraded) is gone.
#[derive(Debug)]
pub(crate) struct ConnectionPlace {
    _permit: OwnedSemaphorePermit,
    open: Arc<AtomicUsize>,
}

impl Drop for ConnectionPlace {
    fn drop(&mut self) {
        self.open.fetch_sub(1, Ordering::Relaxed);
    }
}

/// The `limits.max_connections` places of one listener.
#[derive(Debug)]
pub(crate) struct Connections {
    /// The accept loop takes a place before it accepts, so a permit can be held by no
    /// connection yet.
    pub(crate) places: Arc<Semaphore>,
    max: usize,
    /// Accepted connections holding a place.
    open: Arc<AtomicUsize>,
    /// Limits the "connection limit reached" warning.
    pub(crate) full_warning: Throttle,
}

impl Connections {
    fn new(max: usize) -> Connections {
        Connections {
            places: Arc::new(Semaphore::new(max)),
            max,
            open: Arc::new(AtomicUsize::new(0)),
            full_warning: Throttle::new(Duration::from_secs(60)),
        }
    }

    /// Turns the permit taken before an accept into the accepted connection's
    /// place.
    pub(crate) fn occupy(&self, permit: OwnedSemaphorePermit) -> ConnectionPlace {
        self.open.fetch_add(1, Ordering::Relaxed);
        ConnectionPlace {
            _permit: permit,
            open: Arc::clone(&self.open),
        }
    }

    /// Accepted connections (upgraded ones included).
    pub(crate) fn open(&self) -> usize {
        self.open.load(Ordering::Relaxed)
    }

    pub(crate) fn max(&self) -> usize {
        self.max
    }
}

/// Every concurrency cap of the server.
#[derive(Debug)]
pub(crate) struct Capacity {
    /// The connections of the proxy listener (`listen`).
    pub(crate) connections: Connections,
    /// Those of the check listener (`forward_auth.listen`). They have places of their own:
    /// visitors reach `listen` through the front proxy, and if they took the places away from
    /// the checks, no request would get to any application behind that proxy.
    pub(crate) checks: Connections,
    tunnels: Arc<Semaphore>,
    max_tunnels: usize,
    block_tunnels: Arc<BlockCounter>,
    block_in_flight: Arc<BlockCounter>,
}

impl Capacity {
    pub(crate) fn new(limits: &LimitsConfig) -> Capacity {
        let max_connections = limits.max_connections.get();
        let max_tunnels = limits.max_tunnels.get();
        Capacity {
            connections: Connections::new(max_connections),
            checks: Connections::new(max_connections),
            tunnels: Arc::new(Semaphore::new(max_tunnels)),
            max_tunnels,
            block_tunnels: BlockCounter::new(limits.per_block_tunnels.get()),
            block_in_flight: BlockCounter::new(limits.per_block_in_flight.get()),
        }
    }

    /// A place for a request of `block` that is to be forwarded or that submits a solution,
    /// or `None` if the block has `limits.per_block_in_flight` of them in flight.
    pub(crate) fn in_flight(&self, block: u128) -> Option<BlockSlot> {
        self.block_in_flight.try_acquire(block)
    }

    /// A place for a tunnel of `block`, or `None` if either tunnel cap is reached.
    pub(crate) fn tunnel(&self, block: u128) -> Option<TunnelSlot> {
        let global = Arc::clone(&self.tunnels).try_acquire_owned().ok()?;
        // On `None` the global permit is dropped again.
        let block = self.block_tunnels.try_acquire(block)?;
        Some(TunnelSlot {
            _global: global,
            _block: block,
        })
    }

    pub(crate) fn open_tunnels(&self) -> usize {
        self.max_tunnels
            .saturating_sub(self.tunnels.available_permits())
    }

    pub(crate) fn max_tunnels(&self) -> usize {
        self.max_tunnels
    }

    /// The requests that hold a place in flight, and the IP blocks they come from.
    pub(crate) fn in_flight_stats(&self) -> (usize, usize) {
        (self.block_in_flight.total(), self.block_in_flight.blocks())
    }
}

/// Lets something happen at most once per interval (log lines under load).
#[derive(Debug)]
pub(crate) struct Throttle {
    origin: Instant,
    interval: Duration,
    /// Milliseconds from `origin` of the last occurrence, or `u64::MAX` for never.
    last_ms: AtomicU64,
}

impl Throttle {
    pub(crate) fn new(interval: Duration) -> Throttle {
        Throttle {
            origin: Instant::now(),
            interval,
            last_ms: AtomicU64::new(u64::MAX),
        }
    }

    /// Whether the caller may go ahead now; of concurrent callers at most one wins.
    pub(crate) fn ready(&self) -> bool {
        let now = u64::try_from(self.origin.elapsed().as_millis()).unwrap_or(u64::MAX - 1);
        let interval = u64::try_from(self.interval.as_millis()).unwrap_or(u64::MAX);
        let last = self.last_ms.load(Ordering::Relaxed);
        if last != u64::MAX && now.saturating_sub(last) < interval {
            return false;
        }
        self.last_ms
            .compare_exchange(last, now, Ordering::Relaxed, Ordering::Relaxed)
            .is_ok()
    }
}

#[cfg(test)]
mod tests {
    use std::num::NonZeroUsize;

    use super::*;

    #[test]
    fn block_counter_caps_each_block_and_forgets_empty_ones() {
        let counter = BlockCounter::new(2);
        let a1 = counter.try_acquire(1).unwrap();
        let a2 = counter.try_acquire(1).unwrap();
        assert!(
            counter.try_acquire(1).is_none(),
            "a third place for block 1"
        );
        let b1 = counter.try_acquire(2).unwrap();
        assert_eq!((counter.total(), counter.blocks()), (3, 2));

        drop(a1);
        let a3 = counter.try_acquire(1).unwrap();
        drop((a2, a3, b1));
        assert_eq!((counter.total(), counter.blocks()), (0, 0));
    }

    fn limits(max_tunnels: usize, per_block_tunnels: usize) -> LimitsConfig {
        LimitsConfig {
            max_tunnels: NonZeroUsize::new(max_tunnels).unwrap(),
            per_block_tunnels: NonZeroUsize::new(per_block_tunnels).unwrap(),
            ..LimitsConfig::default()
        }
    }

    #[test]
    fn tunnels_obey_both_caps() {
        let capacity = Capacity::new(&limits(2, 1));
        let a = capacity.tunnel(1).unwrap();
        assert!(capacity.tunnel(1).is_none(), "per-block cap");
        // The refused attempt above released its global permit again.
        let b = capacity.tunnel(2).unwrap();
        assert!(capacity.tunnel(3).is_none(), "global cap");
        assert_eq!(capacity.open_tunnels(), 2);
        drop(a);
        assert!(capacity.tunnel(1).is_some());
        drop(b);
    }

    #[test]
    fn throttle_allows_one_per_interval() {
        let throttle = Throttle::new(Duration::from_secs(3600));
        assert!(throttle.ready());
        assert!(!throttle.ready());
        let always = Throttle::new(Duration::ZERO);
        assert!(always.ready() && always.ready());
    }
}
