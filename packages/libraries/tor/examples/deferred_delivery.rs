//! Withdraw a completed application result while its stream is still draining.
//!
//! Start with an admitted stream and an application-checked result. Finishing
//! request writes is an application boundary; the portable stream has no
//! write-half-close operation. Clean peer EOF fences the stream in both
//! directions. An owner acknowledgment still governs retirement.
//!
//! To withdraw a result while drain is pending, call `withdraw` and keep
//! polling this handle. The owner remains responsible for the same stream.

use core::task::Poll;
use mrml_tor::{CircuitTransport, Error, OutboundStream, RetiringStream};

/// Holds an application result and the stream's independent drain operation.
#[must_use = "keep polling retirement even if the application withdraws its result"]
pub struct DeferredDelivery<'a, C: CircuitTransport, R> {
    retirement: RetiringStream<'a, C, ()>,
    result: Option<R>,
}

impl<'a, C: CircuitTransport, R> DeferredDelivery<'a, C, R> {
    pub fn new(stream: OutboundStream<'a, C>, result: R) -> Self {
        Self {
            retirement: stream.retire_with(()),
            result: Some(result),
        }
    }

    /// Drop the application value immediately and retain the retirement handle.
    pub fn withdraw(&mut self) {
        self.result = None;
    }

    /// `Ready(Some(value))` delivers the value once after drain.
    /// `Ready(None)` reports a drained stream whose delivery was withdrawn.
    /// A drain error discards any remaining value.
    pub fn poll_complete(&mut self) -> Result<Poll<Option<R>>, Error> {
        match self.retirement.poll_complete() {
            Ok(Poll::Pending) => Ok(Poll::Pending),
            Ok(Poll::Ready(())) => Ok(Poll::Ready(self.result.take())),
            Err(error) => {
                self.withdraw();
                Err(error)
            }
        }
    }
}
