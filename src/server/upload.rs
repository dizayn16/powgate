//! The limits around a forwarded request until the upstream's response head
//! arrives: `timeouts.upstream`, `timeouts.upload_min_rate` and `timeouts.upload`.
//!
//! * **Progress** (`timeouts.upstream`): the deadline is `timeouts.upstream` after
//!   the latest progress, where progress is sending the request, each piece of the
//!   request body powgate passes on, and the end of the body. So the timeout covers
//!   connecting and waiting for the response head after the upload, and a gap of
//!   that length inside the upload.
//! * **Minimum rate** (`timeouts.upload_min_rate`): the client must deliver the body
//!   at an average of at least that many bytes per second, measured over the time
//!   powgate spends waiting for it. Time in which the upstream is the slow side (it
//!   does not read the body yet) is not counted. The check starts once the client
//!   has kept powgate waiting for [`UPLOAD_GRACE`] in all, which absorbs a slow
//!   start; so a byte now and then no longer holds a request.
//! * **Total** (`timeouts.upload`, off by default): the body must be complete that
//!   long after forwarding started.
//!
//! When a limit ends while powgate waits for the client's next piece of body, the
//! client is the slow side ([`Expired::Client`], answered with `408`); otherwise the
//! upstream is ([`Expired::Upstream`], `504`).

use std::error::Error as StdError;
use std::future::Future;
use std::num::NonZeroU64;
use std::pin::{Pin, pin};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::task::{Context, Poll};
use std::time::Duration;

use bytes::Bytes;
use hyper::body::{Body, Frame, Incoming, SizeHint};
use tokio::sync::oneshot;
use tokio::time::Instant;

use crate::config::TimeoutsConfig;

/// How long the client may keep powgate waiting for its body, in all, before
/// `timeouts.upload_min_rate` applies.
pub(crate) const UPLOAD_GRACE: Duration = Duration::from_secs(10);

/// While an upload with a minimum rate runs, the limits are judged again at least
/// this often (waiting for the client can start at any moment).
const CHECK_INTERVAL: Duration = Duration::from_secs(1);

/// Error type of [`UploadBody`].
pub(crate) type BoxError = Box<dyn StdError + Send + Sync>;

/// The limits of one forwarded request.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct UploadLimits {
    /// `timeouts.upstream`.
    pub(crate) progress: Duration,
    /// `timeouts.upload_min_rate`, bytes per second.
    pub(crate) min_rate: Option<NonZeroU64>,
    /// `timeouts.upload`.
    pub(crate) total: Option<Duration>,
}

impl UploadLimits {
    pub(crate) fn new(timeouts: &TimeoutsConfig) -> UploadLimits {
        UploadLimits {
            progress: timeouts.upstream,
            min_rate: timeouts.upload_min_rate,
            total: timeouts.upload,
        }
    }
}

/// What [`UploadBody`] has seen so far.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct UploadState {
    /// The latest progress.
    progress: Instant,
    /// Body bytes received from the client.
    received: u64,
    /// Time spent waiting for the client, the current wait excluded.
    waited: Duration,
    /// Since when powgate has been waiting for the client's next piece, if it is.
    waiting_since: Option<Instant>,
    /// Whether the body is complete (or there is none).
    finished: bool,
    /// Whether the client broke the body off, so that it will never be complete.
    failed: bool,
}

/// Progress of one forwarded request, shared between [`UploadBody`] (polled by the
/// upstream connection's task) and [`response_head`].
#[derive(Debug)]
pub(crate) struct UploadClock {
    origin: Instant,
    state: Mutex<UploadState>,
}

impl UploadClock {
    /// A clock for a request whose body is already complete when `finished` (no
    /// body), so that only the progress timeout applies.
    pub(crate) fn new(finished: bool) -> Arc<UploadClock> {
        let origin = Instant::now();
        Arc::new(UploadClock {
            origin,
            state: Mutex::new(UploadState {
                progress: origin,
                received: 0,
                waited: Duration::ZERO,
                waiting_since: None,
                finished,
                failed: false,
            }),
        })
    }

    /// Whether the client broke its body off: it went away or sent an invalid one. An
    /// upstream request that fails after that has failed because of it.
    pub(crate) fn client_failed(&self) -> bool {
        self.lock().failed
    }

    /// The state stays consistent between statements, so a poisoned lock is
    /// recovered rather than propagated.
    fn lock(&self) -> MutexGuard<'_, UploadState> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// The body's poll is left waiting for the client.
    fn on_wait(&self) {
        let mut state = self.lock();
        if state.waiting_since.is_none() {
            state.waiting_since = Some(Instant::now());
        }
    }

    /// The body produced a frame of `bytes` data bytes (or ended, when `end`).
    fn on_frame(&self, bytes: u64, end: bool) {
        let now = Instant::now();
        let mut state = self.lock();
        if let Some(since) = state.waiting_since.take() {
            state.waited = state
                .waited
                .saturating_add(now.saturating_duration_since(since));
        }
        state.received = state.received.saturating_add(bytes);
        state.progress = now;
        state.finished |= end;
    }

    /// The body ended with an error of the client's.
    fn on_failure(&self) {
        self.lock().failed = true;
    }

    fn verdict(&self, limits: &UploadLimits, now: Instant) -> Verdict {
        judge(&self.lock(), self.origin, limits, now)
    }
}

/// What [`response_head`] does next.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Verdict {
    /// Judge again at this moment (or when the response head arrives).
    Wait(Instant),
    /// A limit ran out.
    Expired(Expired),
}

/// The time the client may have kept powgate waiting after delivering `received`
/// bytes: `received / rate` seconds, at least [`UPLOAD_GRACE`].
fn allowed_wait(received: u64, rate: NonZeroU64) -> Duration {
    let millis = u128::from(received) * 1000 / u128::from(rate.get());
    Duration::from_millis(u64::try_from(millis).unwrap_or(u64::MAX)).max(UPLOAD_GRACE)
}

/// The limits of the module docs, applied to `state` at `now`.
fn judge(state: &UploadState, origin: Instant, limits: &UploadLimits, now: Instant) -> Verdict {
    let waiting = state.waiting_since.is_some();
    let slow_side = if waiting {
        Expired::Client
    } else {
        Expired::Upstream
    };
    let progress_deadline = state.progress + limits.progress;
    if now >= progress_deadline {
        return Verdict::Expired(slow_side);
    }
    let mut next = progress_deadline;
    if !state.finished {
        if let Some(total) = limits.total {
            let deadline = origin + total;
            if now >= deadline {
                return Verdict::Expired(slow_side);
            }
            next = next.min(deadline);
        }
        if let Some(rate) = limits.min_rate {
            let current = state
                .waiting_since
                .map_or(Duration::ZERO, |since| now.saturating_duration_since(since));
            let waited = state.waited.saturating_add(current);
            let allowed = allowed_wait(state.received, rate);
            if waited >= allowed {
                return Verdict::Expired(Expired::Client);
            }
            next = next.min(now + (allowed - waited).min(CHECK_INTERVAL));
        }
    }
    Verdict::Wait(next)
}

/// The forwarded request body: the client's body, reporting progress to an
/// [`UploadClock`]. It ends with an error once [`response_head`] gives up on a
/// slow client, so that the upstream request is abandoned at once.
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
                    return Poll::Ready(Some(Err(
                        "the client delivered its upload too slowly".into()
                    )));
                }
                // The sender is gone: no abort can come any more.
                Poll::Ready(Err(_)) => this.abort = None,
                Poll::Pending => {}
            }
        }
        match Pin::new(&mut this.inner).poll_frame(cx) {
            Poll::Pending => {
                this.clock.on_wait();
                Poll::Pending
            }
            Poll::Ready(frame) => {
                let (bytes, end) = match &frame {
                    Some(Ok(frame)) => (
                        frame
                            .data_ref()
                            .map_or(0, |data| u64::try_from(data.len()).unwrap_or(u64::MAX)),
                        this.inner.is_end_stream(),
                    ),
                    Some(Err(_)) => {
                        this.clock.on_failure();
                        (0, true)
                    }
                    None => (0, true),
                };
                this.clock.on_frame(bytes, end);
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

/// Who missed a deadline of [`response_head`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Expired {
    /// The upstream: connecting, reading the body, or answering.
    Upstream,
    /// The client: its request body stopped arriving or arrived too slowly.
    Client,
}

/// Waits for `response` (the upstream request) under the limits of the module docs.
/// On [`Expired::Client`] the upload is abandoned through `abort`.
pub(crate) async fn response_head<F: Future>(
    response: F,
    clock: &UploadClock,
    limits: &UploadLimits,
    abort: Abort,
) -> Result<F::Output, Expired> {
    let mut response = pin!(response);
    loop {
        let deadline = match clock.verdict(limits, Instant::now()) {
            Verdict::Wait(deadline) => deadline,
            Verdict::Expired(slow_side) => {
                if slow_side == Expired::Client {
                    let _ = abort.0.send(());
                }
                return Err(slow_side);
            }
        };
        tokio::select! {
            biased;
            output = response.as_mut() => return Ok(output),
            () = tokio::time::sleep_until(deadline) => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const KIB: u64 = 1024;

    fn limits(min_rate: Option<u64>, total: Option<u64>) -> UploadLimits {
        UploadLimits {
            progress: Duration::from_secs(60),
            min_rate: min_rate.and_then(NonZeroU64::new),
            total: total.map(Duration::from_secs),
        }
    }

    /// A state `secs` seconds after `origin`: `received` bytes, `waited` seconds
    /// waited before, and waiting since `since` seconds after `origin` (if any).
    fn state(
        origin: Instant,
        received: u64,
        waited: u64,
        since: Option<u64>,
        progress: u64,
    ) -> UploadState {
        UploadState {
            progress: origin + Duration::from_secs(progress),
            received,
            waited: Duration::from_secs(waited),
            waiting_since: since.map(|s| origin + Duration::from_secs(s)),
            finished: false,
            failed: false,
        }
    }

    fn at(origin: Instant, secs: u64) -> Instant {
        origin + Duration::from_secs(secs)
    }

    #[test]
    fn allowed_wait_is_bytes_over_rate_after_the_grace() {
        let rate = NonZeroU64::new(KIB).unwrap();
        assert_eq!(allowed_wait(0, rate), UPLOAD_GRACE);
        assert_eq!(allowed_wait(5 * KIB, rate), UPLOAD_GRACE);
        assert_eq!(allowed_wait(30 * KIB, rate), Duration::from_secs(30));
        assert_eq!(
            allowed_wait(u64::MAX, NonZeroU64::MIN),
            Duration::from_millis(u64::MAX)
        );
    }

    #[test]
    fn only_a_failure_of_the_client_counts_as_one() {
        let clock = UploadClock::new(false);
        clock.on_wait();
        clock.on_frame(3, false);
        clock.on_frame(0, true);
        assert!(!clock.client_failed(), "a complete body");
        assert!(!UploadClock::new(true).client_failed(), "no body");
        clock.on_failure();
        assert!(clock.client_failed());
    }

    #[test]
    fn a_trickle_is_cut_after_the_grace_period() {
        let origin = Instant::now();
        let limits = limits(Some(KIB), None);
        // 3 bytes after 9 s of waiting: still within the grace period.
        let trickle = state(origin, 3, 8, Some(8), 8);
        assert!(matches!(
            judge(&trickle, origin, &limits, at(origin, 9)),
            Verdict::Wait(_)
        ));
        // 10 s of waiting for 3 bytes: the client is cut.
        assert_eq!(
            judge(&trickle, origin, &limits, at(origin, 10)),
            Verdict::Expired(Expired::Client)
        );
    }

    #[test]
    fn a_slow_but_steady_upload_passes() {
        let origin = Instant::now();
        let limits = limits(Some(KIB), None);
        // 10 KiB/s for 50 s: 500 KiB after 50 s of waiting, allowed 500 s.
        let steady = state(origin, 500 * KIB, 49, Some(49), 49);
        assert!(matches!(
            judge(&steady, origin, &limits, at(origin, 50)),
            Verdict::Wait(_)
        ));
    }

    #[test]
    fn time_the_upstream_takes_is_not_counted() {
        let origin = Instant::now();
        let limits = limits(Some(KIB), None);
        // 2 KiB received, 2 s waited, not waiting now (the upstream does not read):
        // fine however long, until the progress timeout.
        let blocked = state(origin, 2 * KIB, 2, None, 30);
        assert!(matches!(
            judge(&blocked, origin, &limits, at(origin, 89)),
            Verdict::Wait(_)
        ));
        // The progress timeout then blames the upstream.
        assert_eq!(
            judge(&blocked, origin, &limits, at(origin, 90)),
            Verdict::Expired(Expired::Upstream)
        );
    }

    #[test]
    fn progress_timeout_blames_whoever_is_waited_for() {
        let origin = Instant::now();
        let limits = limits(None, None);
        let waiting = state(origin, 0, 0, Some(5), 5);
        assert_eq!(
            judge(&waiting, origin, &limits, at(origin, 65)),
            Verdict::Expired(Expired::Client)
        );
        let finished = UploadState {
            finished: true,
            ..state(origin, 100, 0, None, 5)
        };
        assert_eq!(
            judge(&finished, origin, &limits, at(origin, 64)),
            Verdict::Wait(at(origin, 65))
        );
        assert_eq!(
            judge(&finished, origin, &limits, at(origin, 65)),
            Verdict::Expired(Expired::Upstream)
        );
    }

    #[test]
    fn total_deadline_applies_only_to_unfinished_uploads() {
        let origin = Instant::now();
        let limits = limits(None, Some(30));
        let uploading = state(origin, 10 * KIB * KIB, 1, Some(29), 29);
        assert_eq!(
            judge(&uploading, origin, &limits, at(origin, 30)),
            Verdict::Expired(Expired::Client)
        );
        let finished = UploadState {
            finished: true,
            ..uploading
        };
        assert!(matches!(
            judge(&finished, origin, &limits, at(origin, 30)),
            Verdict::Wait(_)
        ));
    }

    #[test]
    fn rate_checks_are_repeated_while_uploading() {
        let origin = Instant::now();
        let limits = limits(Some(KIB), None);
        let quiet = state(origin, 100 * KIB, 1, None, 1);
        assert_eq!(
            judge(&quiet, origin, &limits, at(origin, 2)),
            Verdict::Wait(at(origin, 3))
        );
        // Without a minimum rate only the progress deadline is left.
        let limits = UploadLimits {
            min_rate: None,
            ..limits
        };
        assert_eq!(
            judge(&quiet, origin, &limits, at(origin, 2)),
            Verdict::Wait(at(origin, 61))
        );
    }
}
