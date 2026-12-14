//! Bounded echo exchange over an already admitted outbound Tor stream.
//! This module uses only `mrml_tor` and `core`. The localhost test fixture
//! supplies its own stream when it exercises the exchange.
//!
//! Obtain the stream through `mrml_tor::ConsumerSlot::connect` with a trusted
//! allocator that authorizes the exact request. Drive `OutboundStream::poll_open`
//! until it returns `Poll::Ready(())`, then call `EchoExchange::poll` with
//! nonempty scratch space. Resume pending operations through the caller's
//! scheduler.
//!
//! On completion or error, call `OutboundStream::cancel` and drive
//! `OutboundStream::poll_retire` until the owner confirms drain before
//! reusing the slot. A failed drain leaves the slot unavailable.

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
