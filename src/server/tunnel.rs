//! Upgraded connections (WebSocket and others, PROTOCOL.md §7.8): bytes copied in
//! both directions until either side closes, the tunnel carries nothing for
//! `timeouts.tunnel_idle`, or shutdown starts.

use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::task::{Context, Poll};
use std::time::Duration;

use hyper::upgrade::OnUpgrade;
use hyper_util::rt::TokioIo;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::watch;
use tokio::time::Instant;

use super::capacity::{ConnectionPlace, TunnelSlot};
use super::{Stage, stopping};

/// Everything a tunnel holds while it runs.
pub(crate) struct Tunnel {
    /// The client side, handed over once the `101` has been written.
    pub(crate) client: OnUpgrade,
    /// The upstream side.
    pub(crate) upstream: OnUpgrade,
    /// Its place under `limits.max_tunnels` and `limits.per_block_tunnels`.
    pub(crate) slot: TunnelSlot,
    /// The client connection's place under `limits.max_connections`.
    pub(crate) connection: Option<Arc<ConnectionPlace>>,
    /// `timeouts.tunnel_idle`.
    pub(crate) idle: Duration,
    pub(crate) stop: watch::Receiver<Stage>,
}

impl Tunnel {
    /// Runs the tunnel to its end; the places it holds are released afterwards.
    pub(crate) async fn run(self) {
        let Tunnel {
            client,
            upstream,
            slot,
            connection,
            idle,
            mut stop,
        } = self;
        tokio::select! {
            () = relay(client, upstream, idle) => {}
            () = stopping(&mut stop) => {}
        }
        drop((slot, connection));
    }
}

/// Waits for both sides to hand over their connection, then copies bytes in both
/// directions until either side closes or nothing moved for `idle`.
async fn relay(client: OnUpgrade, upstream: OnUpgrade, idle: Duration) {
    let (client, upstream) = match tokio::join!(client, upstream) {
        (Ok(client), Ok(upstream)) => (client, upstream),
        (Err(error), _) | (_, Err(error)) => {
            tracing::debug!("connection upgrade failed: {error}");
            return;
        }
    };
    let activity = Activity::new();
    let mut client = Tracked {
        io: TokioIo::new(client),
        activity: &activity,
    };
    let mut upstream = Tracked {
        io: TokioIo::new(upstream),
        activity: &activity,
    };
    tokio::select! {
        result = tokio::io::copy_bidirectional(&mut client, &mut upstream) => {
            if let Err(error) = result {
                tracing::debug!("upgraded connection ended: {error}");
            }
        }
        () = activity.idle_for(idle) => {
            tracing::debug!("closing an upgraded connection idle for {} s", idle.as_secs());
        }
    }
}

/// When a tunnel last moved a byte.
struct Activity {
    origin: Instant,
    /// Milliseconds from `origin`.
    last_ms: AtomicU64,
}

impl Activity {
    fn new() -> Activity {
        Activity {
            origin: Instant::now(),
            last_ms: AtomicU64::new(0),
        }
    }

    fn touch(&self) {
        let elapsed = u64::try_from(self.origin.elapsed().as_millis()).unwrap_or(u64::MAX);
        self.last_ms.fetch_max(elapsed, Ordering::Relaxed);
    }

    /// Resolves once nothing has moved for `limit`.
    async fn idle_for(&self, limit: Duration) {
        loop {
            let last = Duration::from_millis(self.last_ms.load(Ordering::Relaxed));
            let deadline = self.origin + last + limit;
            if Instant::now() >= deadline {
                return;
            }
            tokio::time::sleep_until(deadline).await;
        }
    }
}

/// One side of a tunnel; every read that returns data counts as activity (each
/// byte written was read from the other side first).
struct Tracked<'a, T> {
    io: T,
    activity: &'a Activity,
}

impl<T: AsyncRead + Unpin> AsyncRead for Tracked<'_, T> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        let before = buf.filled().len();
        let result = Pin::new(&mut this.io).poll_read(cx, buf);
        if buf.filled().len() > before {
            this.activity.touch();
        }
        result
    }
}

impl<T: AsyncWrite + Unpin> AsyncWrite for Tracked<'_, T> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.get_mut().io).poll_write(cx, buf)
    }

    fn poll_write_vectored(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.get_mut().io).poll_write_vectored(cx, bufs)
    }

    fn is_write_vectored(&self) -> bool {
        self.io.is_write_vectored()
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().io).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().io).poll_shutdown(cx)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn idle_for_waits_for_silence() {
        let activity = Activity::new();
        let limit = Duration::from_millis(200);
        let started = Instant::now();
        // Activity every 100 ms for 500 ms keeps it from firing.
        let keep_busy = async {
            for _ in 0..5 {
                tokio::time::sleep(Duration::from_millis(100)).await;
                activity.touch();
            }
            std::future::pending::<()>().await;
        };
        tokio::select! {
            () = activity.idle_for(limit) => {}
            () = keep_busy => {}
        }
        let elapsed = started.elapsed();
        assert!(elapsed >= Duration::from_millis(700), "{elapsed:?}");
    }
}
