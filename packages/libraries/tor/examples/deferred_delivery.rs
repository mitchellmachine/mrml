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
use mrml_tor::{
    CircuitTransport, Connect, ConsumerSlot, ConsumerSlotStatus, Error, OutboundStream,
    OwnedCircuit, RetiringStream,
};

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

/// What the caller can do with the selected slot after withdrawing a request.
pub enum NextAdmission<S> {
    /// Keep polling the original stream or retirement handle on owner progress.
    WaitForDrain,
    /// This slot was quarantined. Stop retrying it.
    Stop,
    /// The slot and fresh circuit passed normal admission.
    Admitted(S),
}

/// Attempt admission only when the local slot is available.
///
/// A Git or HTTP wrapper keeps the original retirement handle while waiting,
/// including the drain-only handle returned by discarding an HTTP result.
/// The allocator must obtain a fresh circuit for this exact request. If it
/// refuses, propagate its error as a separate admission outcome.
pub fn try_admit_next<'s, 'r, C: CircuitTransport>(
    slot: &'s ConsumerSlot<'_>,
    request: Connect<'r, C::Time>,
    allocate: impl FnOnce(Connect<'r, C::Time>) -> Result<C, Error>,
) -> Result<NextAdmission<OutboundStream<'r, OwnedCircuit<'s, C>>>, Error> {
    match slot.status() {
        ConsumerSlotStatus::Reserved => Ok(NextAdmission::WaitForDrain),
        ConsumerSlotStatus::Quarantined => Ok(NextAdmission::Stop),
        ConsumerSlotStatus::Available => {
            slot.connect(request, allocate).map(NextAdmission::Admitted)
        }
    }
}
