//! Example module for a byte protocol that echoes input. Uses only
//! `mrml_tor` and `core` and is exercised by the localhost Tor fixture.
//!
//! Pass in a stream obtained through `ConsumerSlot::connect` with a trusted
//! allocator. Drive `poll_open` before calling `EchoExchange::poll`. When
//! a poll is pending, resume it through the application's scheduler.
//! Use nonempty scratch space. On completion or error, cancel the stream
//! and poll retirement before trying to reuse that consumer's slot.

use core::task::Poll;
use mrml_tor::{CircuitTransport, Error, OutboundStream};

pub struct EchoExchange<'a> {
    input: &'a [u8],
    sent: usize,
    received: usize,
}

impl<'a> EchoExchange<'a> {
    pub const fn new(input: &'a [u8]) -> Self {
        Self {
            input,
            sent: 0,
            received: 0,
        }
    }

    pub fn poll<C: CircuitTransport>(
        &mut self,
        stream: &mut OutboundStream<'_, C>,
        scratch: &mut [u8],
    ) -> Result<Poll<()>, Error> {
        if self.received == self.input.len() {
            return Ok(Poll::Ready(()));
        }
        if self.sent == self.received {
            if let Poll::Ready(count) = stream.poll_write(&self.input[self.sent..])? {
                self.sent += count;
            }
        } else {
            // Consume at most the bytes already accepted by the stream.
            let capacity = scratch.len().min(self.sent - self.received);
            if let Poll::Ready(count) = stream.poll_read(&mut scratch[..capacity])? {
                if count == 0 {
                    return Err(Error::RemoteClosed);
                }
                let end = self.received + count;
                if scratch[..count] != self.input[self.received..end] {
                    return Err(Error::Protocol);
                }
                self.received = end;
            }
        }
        Ok(Poll::Pending)
    }
}
