//! The body type of every response powgate sends.

use std::pin::Pin;
use std::task::{Context, Poll};

use bytes::Bytes;
use hyper::body::{Body, Frame, Incoming, SizeHint};

use super::capacity::BlockSlot;
use super::conn::InFlight;

/// A response body: complete bytes built by powgate, or the upstream's body
/// streamed frame by frame (never buffered, so server-sent events flow through).
///
/// It also carries the connection's [`InFlight`] guard, so that the connection
/// counts as busy until hyper has finished with the body (see `conn`), and for a
/// forwarded request or a submission to the verify endpoint its IP block's place under
/// `limits.per_block_in_flight`.
#[derive(Debug)]
pub(crate) struct ResBody {
    kind: Kind,
    in_flight: Option<InFlight>,
    block_slot: Option<BlockSlot>,
}

#[derive(Debug)]
enum Kind {
    /// Local bytes; `None` once sent (or when empty).
    Full(Option<Bytes>),
    /// The upstream response body.
    Upstream(Incoming),
}

impl ResBody {
    /// A body without content.
    pub(crate) fn empty() -> ResBody {
        ResBody {
            kind: Kind::Full(None),
            in_flight: None,
            block_slot: None,
        }
    }

    /// A complete body.
    pub(crate) fn full(bytes: impl Into<Bytes>) -> ResBody {
        let bytes = bytes.into();
        ResBody {
            kind: Kind::Full((!bytes.is_empty()).then_some(bytes)),
            in_flight: None,
            block_slot: None,
        }
    }

    /// The streamed body of an upstream response.
    pub(crate) fn upstream(body: Incoming) -> ResBody {
        ResBody {
            kind: Kind::Upstream(body),
            in_flight: None,
            block_slot: None,
        }
    }

    /// Attaches the connection's in-flight guard; it is dropped with the body.
    pub(crate) fn attach(&mut self, guard: InFlight) {
        self.in_flight = Some(guard);
    }

    /// Keeps the IP block's in-flight place until the response is complete.
    pub(crate) fn hold(&mut self, slot: BlockSlot) {
        self.block_slot = Some(slot);
    }
}

impl Body for ResBody {
    type Data = Bytes;
    type Error = hyper::Error;

    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, hyper::Error>>> {
        match &mut self.get_mut().kind {
            Kind::Full(bytes) => Poll::Ready(bytes.take().map(|bytes| Ok(Frame::data(bytes)))),
            Kind::Upstream(body) => Pin::new(body).poll_frame(cx),
        }
    }

    fn is_end_stream(&self) -> bool {
        match &self.kind {
            Kind::Full(bytes) => bytes.is_none(),
            Kind::Upstream(body) => body.is_end_stream(),
        }
    }

    fn size_hint(&self) -> SizeHint {
        match &self.kind {
            Kind::Full(bytes) => SizeHint::with_exact(
                bytes
                    .as_ref()
                    .map_or(0, |bytes| u64::try_from(bytes.len()).unwrap_or(u64::MAX)),
            ),
            Kind::Upstream(body) => body.size_hint(),
        }
    }
}

#[cfg(test)]
mod tests {
    use http_body_util::BodyExt as _;

    use super::*;

    #[tokio::test]
    async fn full_body_yields_its_bytes_once() {
        let body = ResBody::full("hello");
        assert!(!body.is_end_stream());
        assert_eq!(body.size_hint().exact(), Some(5));
        let collected = body.collect().await.unwrap().to_bytes();
        assert_eq!(&collected[..], b"hello");
    }

    #[test]
    fn empty_bodies_end_immediately() {
        for body in [ResBody::empty(), ResBody::full(Bytes::new())] {
            assert!(body.is_end_stream());
            assert_eq!(body.size_hint().exact(), Some(0));
        }
    }
}
