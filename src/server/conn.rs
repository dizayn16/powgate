//! Per-connection timeouts: `timeouts.header_read` and `timeouts.idle`
//! (`docs/CONFIG.md`).
//!
//! hyper's own `header_read_timeout` cannot express two separate limits: it arms one
//! timer whenever the connection waits for a request head, including the idle time
//! between keep-alive requests, so it would close idle connections after
//! `header_read` instead of `idle`. powgate therefore disables it and tracks the
//! phase of every connection itself:
//!
//! | Phase  | Entered when                                              | Deadline          |
//! |--------|-----------------------------------------------------------|-------------------|
//! | `Head` | the connection is accepted, or the first byte of a request arrives on an idle connection | `header_read` after that |
//! | `Busy` | hyper has parsed a request head and calls the service     | none              |
//! | `Idle` | the response has been sent completely (its body is dropped) | `idle` after that |
//!
//! [`TimedStream`] wraps the TCP stream and reports reads, [`ConnTimer::begin`]
//! returns an [`InFlight`] guard that the response body carries, and [`watchdog`]
//! resolves when the deadline of the current phase passes; the connection task then
//! drops the connection, which closes the socket. A connection that is upgraded
//! (WebSocket) leaves hyper and with it the watchdog, so tunnels have no timeout.

use std::future::Future;
use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::task::{Context, Poll};
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::TcpStream;
use tokio::sync::watch;
use tokio::time::Instant;

/// The phase of a connection; see the module docs.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Phase {
    /// Receiving a request head; the connection is closed at `deadline`.
    Head { deadline: Instant },
    /// A request is in flight; no deadline.
    Busy,
    /// Waiting for the next request; the connection is closed at `deadline`.
    Idle { deadline: Instant },
}

impl Phase {
    fn deadline(self) -> Option<Instant> {
        match self {
            Phase::Head { deadline } | Phase::Idle { deadline } => Some(deadline),
            Phase::Busy => None,
        }
    }
}

/// The timeout state of one connection, shared by its stream, its service and the
/// response bodies it produces.
#[derive(Debug)]
pub(crate) struct ConnTimer {
    header_read: Duration,
    idle: Duration,
    /// Requests whose response is not finished. HTTP/1 handles one request at a
    /// time, so this is 0 or 1; a counter keeps the phase right even if a guard
    /// outlived the next request.
    in_flight: AtomicUsize,
    phase: watch::Sender<Phase>,
}

impl ConnTimer {
    /// The timer of a freshly accepted connection (phase `Head`, so a connection
    /// that never sends a complete request head is closed after `header_read`), and
    /// the watchdog future that resolves when the connection has timed out.
    pub(crate) fn new(
        header_read: Duration,
        idle: Duration,
    ) -> (Arc<ConnTimer>, impl Future<Output = ()> + Send + 'static) {
        let (phase, receiver) = watch::channel(Phase::Head {
            deadline: Instant::now() + header_read,
        });
        let timer = Arc::new(ConnTimer {
            header_read,
            idle,
            in_flight: AtomicUsize::new(0),
            phase,
        });
        (timer, watchdog(receiver))
    }

    /// Marks a request as in flight until the returned guard is dropped.
    pub(crate) fn begin(self: &Arc<Self>) -> InFlight {
        self.in_flight.fetch_add(1, Ordering::Relaxed);
        self.phase.send_replace(Phase::Busy);
        InFlight(Arc::clone(self))
    }

    /// Called after every read that returned data: the first byte that arrives on an
    /// idle connection starts a request head.
    fn on_data(&self) {
        if !matches!(*self.phase.borrow(), Phase::Idle { .. }) {
            return;
        }
        self.phase.send_if_modified(|phase| match phase {
            Phase::Idle { .. } => {
                *phase = Phase::Head {
                    deadline: Instant::now() + self.header_read,
                };
                true
            }
            Phase::Head { .. } | Phase::Busy => false,
        });
    }
}

/// Keeps a connection in phase `Busy`. Carried by the response body, so the request
/// counts as in flight until hyper has written (or abandoned) the whole response.
#[derive(Debug)]
pub(crate) struct InFlight(Arc<ConnTimer>);

impl Drop for InFlight {
    fn drop(&mut self) {
        let timer = &self.0;
        // Every guard comes from one `begin`, so the count is at least 1 here;
        // `fetch_sub` returns the previous value, 1 for the last request in flight.
        if timer.in_flight.fetch_sub(1, Ordering::Relaxed) == 1 {
            timer.phase.send_replace(Phase::Idle {
                deadline: Instant::now() + timer.idle,
            });
        }
    }
}

/// Resolves when the deadline of the connection's current phase has passed.
async fn watchdog(mut phase: watch::Receiver<Phase>) {
    loop {
        let deadline = phase.borrow_and_update().deadline();
        let expired = async {
            match deadline {
                Some(deadline) => tokio::time::sleep_until(deadline).await,
                None => std::future::pending().await,
            }
        };
        tokio::select! {
            changed = phase.changed() => {
                if changed.is_err() {
                    // Every sender is gone, so is the connection: nothing to watch.
                    return std::future::pending().await;
                }
            }
            () = expired => return,
        }
    }
}

/// The TCP stream of a connection; reports reads to its [`ConnTimer`].
///
/// It wraps the stream at the tokio level (`AsyncRead`/`AsyncWrite`) and is handed
/// to hyper through `hyper_util::rt::TokioIo`, which needs no `unsafe` code.
#[derive(Debug)]
pub(crate) struct TimedStream {
    io: TcpStream,
    timer: Arc<ConnTimer>,
}

impl TimedStream {
    pub(crate) fn new(io: TcpStream, timer: Arc<ConnTimer>) -> TimedStream {
        TimedStream { io, timer }
    }
}

impl AsyncRead for TimedStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        let before = buf.filled().len();
        let result = Pin::new(&mut this.io).poll_read(cx, buf);
        if buf.filled().len() > before {
            this.timer.on_data();
        }
        result
    }
}

impl AsyncWrite for TimedStream {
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

    // Real time: tokio's sleeps never fire early, so lower bounds are exact; upper
    // bounds are generous to stay reliable on a busy machine.
    const SHORT: Duration = Duration::from_millis(100);
    const LONG: Duration = Duration::from_secs(30);
    const SLACK: Duration = Duration::from_secs(5);

    fn phase(timer: &ConnTimer) -> Phase {
        *timer.phase.borrow()
    }

    #[tokio::test]
    async fn new_connection_times_out_after_header_read() {
        let (_timer, watchdog) = ConnTimer::new(SHORT, LONG);
        let started = Instant::now();
        watchdog.await;
        let elapsed = started.elapsed();
        assert!(elapsed >= SHORT && elapsed < SHORT + SLACK, "{elapsed:?}");
    }

    #[tokio::test]
    async fn busy_connection_does_not_time_out() {
        let (timer, watchdog) = ConnTimer::new(SHORT, SHORT);
        let guard = timer.begin();
        assert_eq!(phase(&timer), Phase::Busy);
        let outcome = tokio::time::timeout(SHORT * 4, watchdog).await;
        assert!(
            outcome.is_err(),
            "the watchdog fired while a request was in flight"
        );
        drop(guard);
    }

    #[tokio::test]
    async fn idle_until_the_first_byte_then_header_read() {
        let (timer, watchdog) = ConnTimer::new(SHORT, LONG);
        let mut watchdog = std::pin::pin!(watchdog);
        drop(timer.begin());
        assert!(matches!(phase(&timer), Phase::Idle { .. }));

        // Idle for several times `header_read`: still open.
        let early = tokio::time::timeout(SHORT * 4, watchdog.as_mut()).await;
        assert!(
            early.is_err(),
            "an idle connection was closed after header_read"
        );

        // A byte arrives: the head phase starts and ends `header_read` later.
        timer.on_data();
        assert!(matches!(phase(&timer), Phase::Head { .. }));
        let started = Instant::now();
        watchdog.await;
        let elapsed = started.elapsed();
        assert!(elapsed >= SHORT && elapsed < SHORT + SLACK, "{elapsed:?}");
    }

    #[tokio::test]
    async fn idle_connection_times_out_after_idle() {
        let (timer, watchdog) = ConnTimer::new(LONG, SHORT);
        drop(timer.begin());
        let started = Instant::now();
        watchdog.await;
        let elapsed = started.elapsed();
        assert!(elapsed >= SHORT && elapsed < SHORT + SLACK, "{elapsed:?}");
    }

    #[test]
    fn data_outside_idle_changes_nothing() {
        let (timer, _watchdog) = ConnTimer::new(SHORT, LONG);
        let before = phase(&timer);
        timer.on_data();
        assert_eq!(phase(&timer), before, "the head deadline moved");
        let guard = timer.begin();
        timer.on_data();
        assert_eq!(phase(&timer), Phase::Busy);
        drop(guard);
        assert!(matches!(phase(&timer), Phase::Idle { .. }));
    }
}
