//! Per-connection timeouts: `timeouts.header_read`, `timeouts.idle` and
//! `timeouts.write_stall` (`docs/CONFIG.md`).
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
//! (WebSocket) leaves hyper and with it the watchdog; `tunnel` has its own idle
//! timeout.
//!
//! Independently of the phase, [`TimedStream`] fails a write that has been blocked
//! for `write_stall` (the client stopped reading while powgate has data for it), in
//! every phase and in tunnels too. A connection with nothing to send never stalls,
//! however quiet it is.
//!
//! A write is blocked until the kernel lets powgate write again, which can lag
//! well behind the client's reading:
//!
//! * Linux signals that a TCP socket is writable only when the data queued in it
//!   (unsent and unacknowledged) has fallen to two thirds of its send buffer, which
//!   grows by itself up to `net.ipv4.tcp_wmem` (4 MB by default). A client reading
//!   steadily at 30 KB/s could need over 40 s to drain that, and be cut. On Linux
//!   powgate therefore sets `TCP_NOTSENT_LOWAT` ([`limit_unsent_data`]): the socket
//!   is then writable as soon as less than half of [`NOTSENT_LOWAT`] is unsent, so
//!   a write unblocks after the client has read about one write's worth (and one
//!   window update of its TCP, about 64 KB on loopback). With the 30 s default, a
//!   client reading 3 KB/s or more is not cut; the option also keeps the kernel
//!   from queuing megabytes for a client that stopped reading.
//! * BSD-derived systems such as macOS learn about a slow reader's small window
//!   openings only from zero-window probes, at least 5 s apart; steady readers of
//!   4 to 16 KB/s showed blocked writes of up to 5.3 s there. powgate cannot set
//!   `TCP_NOTSENT_LOWAT` on them without `unsafe` code.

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
use tokio::time::{Instant, Sleep};

/// `TCP_NOTSENT_LOWAT` of client connections on Linux: at most this much data
/// waits unsent in the kernel (plus the write in progress); see the module docs.
#[cfg_attr(
    not(any(target_os = "linux", target_os = "android")),
    allow(dead_code, reason = "only Linux and Android can set the option")
)]
pub(crate) const NOTSENT_LOWAT: u32 = 16 * 1024;

/// Sets `TCP_NOTSENT_LOWAT` ([`NOTSENT_LOWAT`]) on a client connection, so that a
/// blocked write means that the client stopped reading, not that a large kernel
/// buffer is still draining. Linux and Android only; elsewhere it does nothing.
#[cfg(any(target_os = "linux", target_os = "android"))]
pub(crate) fn limit_unsent_data(stream: &TcpStream) {
    if let Err(error) = socket2::SockRef::from(stream).set_tcp_notsent_lowat(NOTSENT_LOWAT) {
        tracing::debug!("cannot set TCP_NOTSENT_LOWAT: {error}");
    }
}

/// See the Linux version: other systems have no safe way to set the option.
#[cfg(not(any(target_os = "linux", target_os = "android")))]
pub(crate) fn limit_unsent_data(_stream: &TcpStream) {}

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

/// The TCP stream of a connection; reports reads to its [`ConnTimer`] and fails
/// writes that stay blocked for `write_stall`.
///
/// It wraps the stream at the tokio level (`AsyncRead`/`AsyncWrite`) and is handed
/// to hyper through `hyper_util::rt::TokioIo`, which needs no `unsafe` code.
#[derive(Debug)]
pub(crate) struct TimedStream<T = TcpStream> {
    io: T,
    timer: Arc<ConnTimer>,
    write_stall: Duration,
    /// Runs while a write is blocked; created at the first stall.
    stall: Option<Pin<Box<Sleep>>>,
    /// Whether the last write attempt was blocked (and `stall` is armed for it).
    stalled: bool,
}

impl<T> TimedStream<T> {
    pub(crate) fn new(io: T, timer: Arc<ConnTimer>, write_stall: Duration) -> TimedStream<T> {
        TimedStream {
            io,
            timer,
            write_stall,
            stall: None,
            stalled: false,
        }
    }

    /// Passes a finished attempt through; for a blocked one, arms the stall timer
    /// (once per stall) and fails the attempt when it expires. Only a finished
    /// write ends a stall (`progress`): a flush or shutdown that completes says
    /// nothing about the client reading.
    fn watch_write<R>(
        &mut self,
        cx: &mut Context<'_>,
        attempt: Poll<io::Result<R>>,
        progress: bool,
    ) -> Poll<io::Result<R>> {
        if attempt.is_ready() {
            if progress {
                self.stalled = false;
            }
            return attempt;
        }
        let deadline = Instant::now() + self.write_stall;
        let stall = self
            .stall
            .get_or_insert_with(|| Box::pin(tokio::time::sleep_until(deadline)));
        if !self.stalled {
            self.stalled = true;
            stall.as_mut().reset(deadline);
        }
        match stall.as_mut().poll(cx) {
            Poll::Ready(()) => Poll::Ready(Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "the client stopped reading",
            ))),
            Poll::Pending => Poll::Pending,
        }
    }
}

impl<T: AsyncRead + Unpin> AsyncRead for TimedStream<T> {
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

impl<T: AsyncWrite + Unpin> AsyncWrite for TimedStream<T> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        let attempt = Pin::new(&mut this.io).poll_write(cx, buf);
        this.watch_write(cx, attempt, true)
    }

    fn poll_write_vectored(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        let attempt = Pin::new(&mut this.io).poll_write_vectored(cx, bufs);
        this.watch_write(cx, attempt, true)
    }

    fn is_write_vectored(&self) -> bool {
        self.io.is_write_vectored()
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        let attempt = Pin::new(&mut this.io).poll_flush(cx);
        this.watch_write(cx, attempt, false)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        let attempt = Pin::new(&mut this.io).poll_shutdown(cx);
        this.watch_write(cx, attempt, false)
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

    /// A stream over one end of an in-memory pipe with a 64-byte buffer.
    fn piped(
        stall: Duration,
    ) -> (
        TimedStream<tokio::io::DuplexStream>,
        tokio::io::DuplexStream,
    ) {
        let (ours, theirs) = tokio::io::duplex(64);
        let (timer, _watchdog) = ConnTimer::new(LONG, LONG);
        (TimedStream::new(ours, timer, stall), theirs)
    }

    #[tokio::test]
    async fn blocked_write_fails_after_write_stall() {
        use tokio::io::AsyncWriteExt as _;
        let (mut stream, _peer) = piped(SHORT);
        let started = Instant::now();
        let chunk = [0u8; 1024];
        // Fills the pipe, then blocks because the peer never reads.
        let error = loop {
            match stream.write(&chunk).await {
                Ok(_) => {}
                Err(error) => break error,
            }
        };
        assert_eq!(error.kind(), io::ErrorKind::TimedOut);
        let elapsed = started.elapsed();
        assert!(elapsed >= SHORT && elapsed < SHORT + SLACK, "{elapsed:?}");
    }

    #[tokio::test]
    async fn slow_reader_and_quiet_stream_do_not_stall() {
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
        let (mut stream, mut peer) = piped(SHORT);
        // A reader that empties the pipe every 50 ms keeps every write moving, even
        // though each one blocks for a while.
        let reader = tokio::spawn(async move {
            let mut sink = [0u8; 64];
            let mut total = 0;
            while total < 1024 {
                tokio::time::sleep(Duration::from_millis(50)).await;
                total += peer.read(&mut sink).await.unwrap();
            }
            peer
        });
        let chunk = [1u8; 512];
        for _ in 0..2 {
            stream.write_all(&chunk).await.unwrap();
        }
        let _peer = reader.await.unwrap();
        // Nothing to send for several times `write_stall`: no error afterwards.
        tokio::time::sleep(SHORT * 3).await;
        stream.write_all(b"still fine").await.unwrap();
    }

    #[tokio::test]
    async fn flushing_does_not_postpone_a_stall() {
        use tokio::io::AsyncWriteExt as _;
        let (mut stream, _peer) = piped(SHORT);
        let started = Instant::now();
        let chunk = [0u8; 1024];
        let error = loop {
            // A flush completes at once, but the client still does not read.
            stream.flush().await.unwrap();
            match tokio::time::timeout(Duration::from_millis(20), stream.write(&chunk)).await {
                Ok(Ok(_)) | Err(_) => {}
                Ok(Err(error)) => break error,
            }
            assert!(
                started.elapsed() < SHORT + SLACK,
                "the stall never ended the write"
            );
        };
        assert_eq!(error.kind(), io::ErrorKind::TimedOut);
    }

    #[cfg(any(target_os = "linux", target_os = "android"))]
    #[tokio::test]
    async fn client_connections_limit_unsent_data() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let client = TcpStream::connect(listener.local_addr().unwrap());
        let (client, accepted) = tokio::join!(client, listener.accept());
        let (_client, (stream, _)) = (client.unwrap(), accepted.unwrap());
        limit_unsent_data(&stream);
        let lowat = socket2::SockRef::from(&stream).tcp_notsent_lowat().unwrap();
        assert_eq!(lowat, NOTSENT_LOWAT);
    }
}
