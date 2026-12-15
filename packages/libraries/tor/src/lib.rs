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
//! stream exists, allocation reports owner availability. Use
//! [ConsumerSlot::status] to distinguish a held reservation
//! from a quarantined slot after the stream handle is gone. An available slot
//! still requires fresh admission before opening. The Network update lease
//! remains specific to the updater.
//!
//! [`Destination::new`] selects [`ExitAddressFamily::Default`] for DNS names
//! and IP literals. Use [`Destination::with_exit_address_family`] to select an
//! IPv6 policy for a DNS name. Non-default policies on IP literals return
//! [`Error::Destination`]. The exit resolves the hostname. The selected policy
//! is part of the exact destination compared by the slot and circuit owner.
//!
//! Use the same destination and caller-assigned isolation in the slot and
//! [`Connect`]. Keep the deadline in the owner's monotonic clock domain.
//!
//! ```rust
//! use core::num::NonZeroU16;
//! use mrml_tor::{Connect, ConsumerSlot, Destination, Error, ExitAddressFamily, Isolation};
//!
//! pub fn prepare_exit_request<'a, T: Copy>(
//!     host: &'a str,
//!     port: NonZeroU16,
//!     family: ExitAddressFamily,
//!     isolation: Isolation,
//!     deadline: T,
//! ) -> Result<(ConsumerSlot<'a>, Connect<'a, T>), Error> {
//!     let destination = Destination::new(host, port)?.with_exit_address_family(family)?;
//!     let slot = ConsumerSlot::new(destination, isolation);
//!     let request = Connect {
//!         destination,
//!         isolation,
//!         deadline,
//!     };
//!     Ok((slot, request))
//! }
//! ```
//!
//! Preparing these values does not allocate a circuit. [`ConsumerSlot::connect`]
//! requires a trusted allocator for the exact request. [`ConsumerSlot::connect_owner`]
//! takes an existing owner proof and supports only [`ExitAddressFamily::Default`]
//! under the current scope. [`OutboundStream::new`] takes an already owned
//! circuit directly, without reserving a slot.
//!
//! See `examples/in_memory_client.rs` for two separate
//! flows. Inspect ordinary link cells with [wire::versions::Negotiated] and
//! [wire::cell_feed::CellFeed]. Then prepare a typed DNS request, open an
//! admitted stream with a fixture owner, and release its echo result only
//! after drain. It reuses the bounded echo exchange from
//! `examples/echo_exchange.rs`, which the localhost fixture also drives.
//!
//! Windows, Linux, and Gigakernel callers can use the same stream API. An
//! installed adapter must supply the authorized requester, directed endpoints,
//! operation, route, and fresh circuit from the retained owner handoff. It also
//! supplies the monotonic clock, entropy, authenticated relay bodies, and
//! confirmed retirement for that circuit. Use one original deadline throughout.
//! Schedule pending I/O and keep the owner through retirement on success,
//! cancellation, and error. A missing owner leaves the request unavailable.
//!
//! Git and other HTTPS callers can share the HTTP library's
//! `run_admitted_tor_h2` on the open stream. Pass the same [Destination] to
//! its authority policy and let that adapter handle TLS verification, HTTP/2,
//! and deferred result delivery. The Git caller supplies its upload-pack
//! exchange. This keeps transport selection and retirement on the same stream.

#[cfg(test)]
extern crate std;

mod admission;
mod consumer;
mod fixed_reply;
pub mod sendme;
mod stream;
pub mod wire;
pub use admission::{OwnerAdmission, OwnerCircuit, ScopedCircuitTransport};
pub use consumer::{ConsumerDrainStatus, ConsumerSlot, ConsumerSlotStatus, OwnedCircuit};
pub use fixed_reply::{FixedReply, FixedReplyProgress};
pub use stream::{
    CircuitTransport, Connect, Destination, Error, ExitAddressFamily, Isolation, OutboundStream,
    RetirementStatus, RetiringStream, StreamObservation, StreamStatus,
};
