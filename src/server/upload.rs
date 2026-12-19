//! `timeouts.upstream` around a forwarded request: a progress timeout.
//!
//! The deadline is `timeouts.upstream` after the latest progress, where progress is
//! sending the request, each piece of the request body powgate passes on, and the
//! end of the body. So the timeout covers connecting and waiting for the response
//! head after the upload, and a gap of that length inside the upload, but a slow
//! upload that keeps moving is never cut.
//!
//! When the deadline passes while powgate waits for the client's next piece of
//! body, the client is the slow side ([`Expired::Client`], answered with `408`);
//! otherwise the upstream is ([`Expired::Upstream`], `504`).

use std::error::Error as StdError;
use std::future::Future;
use std::pin::{Pin, pin};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::task::{Context, Poll};
use std::time::Duration;

use bytes::Bytes;
use hyper::body::{Body, Frame, Incoming, SizeHint};
use tokio::sync::oneshot;
use tokio::time::Instant;

/// Error type of [`UploadBody`].
pub(crate) type BoxError = Box<dyn StdError + Send + Sync>;

/// Progress of one forwarded request, shared between [`UploadBody`] (polled by the
/// upstream connection's task) and [`response_head`].
#[derive(Debug)]
pub(crate) struct UploadClock {
    origin: Instant,
    /// Milliseconds from `origin` to the latest progress.
    progress_ms: AtomicU64,
    /// Whether the body's last poll was left waiting for the client.
    waiting_for_client: AtomicBool,
}

impl UploadClock {
    pub(crate) fn new() -> Arc<UploadClock> {
        Arc::new(UploadClock {
            origin: Instant::now(),
            progress_ms: AtomicU64::new(0),
            waiting_for_client: AtomicBool::new(false),
        })
    }

    fn touch(&self) {
        let elapsed = u64::try_from(self.origin.elapsed().as_millis()).unwrap_or(u64::MAX);
        self.progress_ms.fetch_max(elapsed, Ordering::Relaxed);
    }

    fn deadline(&self, timeout: Duration) -> Instant {
        self.origin + Duration::from_millis(self.progress_ms.load(Ordering::Relaxed)) + timeout
    }
}

/// The forwarded request body: the client's body, reporting progress to an
/// [`UploadClock`]. It ends with an error once [`response_head`] gives up on a
/// stalled client, so that the upstream request is abandoned at once.
#[derive(Debug)]
pub(crate) struct UploadBody {
    inner: Incoming,
    clock: Arc<UploadClock>,
    /// Fires when the upload is to be abandoned; `None` once that can no longer
    /// happen.
    abort: Option<oneshot::Receiver<()>>,
}

/// Lets [`response_head`] abandon an upload.
#[derive(Debug)]
pub(crate) struct Abort(oneshot::Sender<()>);

impl UploadBody {
    pub(crate) fn new(inner: Incoming, clock: Arc<UploadClock>) -> (UploadBody, Abort) {
        let (abort, aborted) = oneshot::channel();
        let body = UploadBody {
            inner,
            clock,
            abort: Some(aborted),
        };
        (body, Abort(abort))
    }
}

impl Body for UploadBody {
    type Data = Bytes;
    type Error = BoxError;

    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, BoxError>>> {
        let this = self.get_mut();
        if let Some(abort) = &mut this.abort {
            match Pin::new(abort).poll(cx) {
                Poll::Ready(Ok(())) => {
                    return Poll::Ready(Some(Err("the client stalled its upload".into())));
                }
                // The sender is gone: no abort can come any more.
                Poll::Ready(Err(_)) => this.abort = None,
                Poll::Pending => {}
            }
        }
        match Pin::new(&mut this.inner).poll_frame(cx) {
            Poll::Pending => {
                this.clock.waiting_for_client.store(true, Ordering::Relaxed);
                Poll::Pending
            }
            Poll::Ready(frame) => {
                this.clock
                    .waiting_for_client
                    .store(false, Ordering::Relaxed);
                this.clock.touch();
                Poll::Ready(frame.map(|frame| frame.map_err(BoxError::from)))
            }
        }
    }

    fn is_end_stream(&self) -> bool {
        self.inner.is_end_stream()
    }

    fn size_hint(&self) -> SizeHint {
        self.inner.size_hint()
    }
}

/// Who missed the deadline of [`response_head`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Expired {
    /// The upstream: connecting, reading the body, or answering.
    Upstream,
    /// The client: its request body stopped arriving.
    Client,
}

/// Waits for `response` (the upstream request) under the progress timeout of the
/// module docs. On [`Expired::Client`] the upload is abandoned through `abort`.
pub(crate) async fn response_head<F: Future>(
    response: F,
    clock: &UploadClock,
    abort: Abort,
    timeout: Duration,
) -> Result<F::Output, Expired> {
    let mut response = pin!(response);
    loop {
        let deadline = clock.deadline(timeout);
        tokio::select! {
            biased;
            output = response.as_mut() => return Ok(output),
            () = tokio::time::sleep_until(deadline) => {
                // Progress may have moved the deadline while this sleep ran.
                if clock.deadline(timeout) > Instant::now() {
                    continue;
                }
                if clock.waiting_for_client.load(Ordering::Relaxed) {
                    let _ = abort.0.send(());
                    return Err(Expired::Client);
                }
                return Err(Expired::Upstream);
            }
        }
    }
}
