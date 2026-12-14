#![no_std]
#![forbid(unsafe_code)]
//! Portable outbound Tor stream state. A trusted circuit owner supplies fresh
//! admission, authenticated relay cells, flow control and retirement.
//!
//! Git and gitd can keep a [ConsumerSlot] per local isolation scope and call
//! [ConsumerSlot::connect] with the selected destination and caller deadline.
//! The allocation callback must obtain a fresh, destination-bound circuit
//! from the platform owner. With no authorized owner it returns
//! [Error::Unavailable]. The caller may start TLS or a byte protocol after
//! [OutboundStream::poll_open] succeeds. It must drive
//! [OutboundStream::poll_retire] before attempting a new connection on the
//! same slot. To defer delivery of a completed application result, move it
//! and the stream into [OutboundStream::retire_with], then poll
//! [RetiringStream::poll_complete]. [RetiringStream::status] observes whether
//! the result is pending, delivered, or discarded after a drain error. Peer
//! EOF can end reads before retirement. [OutboundStream::observation] shows
//! when the stream is waiting for CONNECTED and whether clean peer EOF was
//! observed.
//! Report confirmed close only after retirement is ready, even if the original
//! request deadline elapsed during teardown. [OutboundStream::status] reports
//! the last observed stream phase without driving I/O or retirement. Before a
//! stream exists, allocation reports owner availability. The Network update
//! lease remains specific to the updater.
//!
//! Build the destination with [Destination::with_exit_address_family] to opt
//! into a DNS address-family policy. Use that same destination for the slot
//! and the circuit owner's request. The exit resolves the hostname.
//! [ConsumerSlot::connect_owner] accepts only the default policy with the
//! current scoped owner contract.
//!
//! See `examples/echo_exchange.rs` for a Tor-only consumer that handles
//! partial writes, short reads, and pending operations. The localhost fixture
//! builds and drives that module with a bounded scratch buffer.

#[cfg(test)]
extern crate std;

mod admission;
mod consumer;
pub mod sendme;
mod stream;
pub mod wire;
pub use admission::{OwnerAdmission, OwnerCircuit, ScopedCircuitTransport};
pub use consumer::{ConsumerSlot, OwnedCircuit};
pub use stream::{
    CircuitTransport, Connect, Destination, Error, ExitAddressFamily, Isolation, OutboundStream,
    RetirementStatus, RetiringStream, StreamObservation, StreamStatus,
};
