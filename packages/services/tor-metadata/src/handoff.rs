//! Read-only consumer and retirement of an owner-issued metadata stream.
use super::{ReadError, TorMetadataService};
use mrml_kernel::{Capability, CapabilitySpace, ObjectId};
use core::{num::NonZeroU64, task::Poll, time::Duration};
use mrml_network_lease::{
    StreamOperation,
    guest::{Binding, GuestStream, InstalledLink},
};
use mrml_runtime::Instant;

#[path = "installed.rs"]
mod installed;
pub use installed::{PendingRelease, ReleaseRequest, RetiredRelease};

/// These correlation fields are local to the provider and never enter the request.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Selection {
    pub endpoint: ObjectId,
    pub consumer: ObjectId,
    pub attempt: NonZeroU64,
    pub circuit: NonZeroU64,
    pub operation: StreamOperation,
    pub started: Instant,
    pub budget: Duration,
}

impl Selection {
    fn require(
        &self,
        endpoint: ObjectId,
        issued: Self,
        admitted: Binding,
    ) -> Result<(), ReadError> {
        if self.endpoint != endpoint
            || *self != issued
            || self.operation != admitted.operation
            || self.circuit != admitted.circuit
        {
            return Err(ReadError::Denied);
        }
        Ok(())
    }

    fn check_deadline(&self) -> Result<(), ReadError> {
        if self.started.elapsed() >= self.budget {
            return Err(ReadError::Unavailable);
        }
        Ok(())
    }
}

/// A lease retains custody of the selected Network stream.
pub type AdmittedStream<S> = mrml_network_lease::UpdateStreamLease<S, Selection>;

impl TorMetadataService {
    /// Refusal leaves the lease with its caller for explicit retirement.
    pub fn consume_release<const N: usize, L: InstalledLink>(
        &self,
        caps: &CapabilitySpace<N>,
        read: Capability,
        expected: Selection,
        admitted: Option<&mut AdmittedStream<GuestStream<L>>>,
        _output: &mut [u8],
    ) -> Result<usize, ReadError> {
        self.authorize_read(caps, read)?;
        let admitted = admitted.ok_or(ReadError::Unavailable)?;
        let issued = *admitted.binding();
        let authenticated = admitted.with_guest_stream(|stream| stream.binding());
        expected.require(self.endpoint, issued, authenticated)?;
        expected.check_deadline()?;
        // No provider or owner-approved destination policy is installed.
        Err(ReadError::Unavailable)
    }

    /// Fence the selected stream and poll for its authenticated drain. Keep
    /// the lease while pending. Cleanup remains possible after request expiry.
    pub fn poll_cancel_release<const N: usize, L: InstalledLink>(
        &self,
        caps: &CapabilitySpace<N>,
        read: Capability,
        expected: Selection,
        admitted: &mut AdmittedStream<GuestStream<L>>,
    ) -> Result<Poll<()>, ReadError> {
        self.authorize_read(caps, read)?;
        let issued = *admitted.binding();
        admitted.with_guest_stream(|stream| {
            expected.require(self.endpoint, issued, stream.binding())?;
            stream.poll_retire().map_err(|_| ReadError::Unavailable)
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use mrml_kernel::Rights;
    use mrml_network_lease::guest::{self, Delivery, Peer, Status};

    pub(super) struct CancelLink {
        pub(super) binding: Binding,
        pub(super) exchanges: u64,
    }

    impl InstalledLink for CancelLink {
        fn exchange(&mut self, peer: Peer, request: &[u8], reply: &mut [u8]) -> Option<Delivery> {
            self.exchanges += 1;
            let (opcode, status) = match self.exchanges {
                1 => (guest::ACQUIRE_BOUND, Status::Ready),
                2 => (guest::RETIRE, Status::Pending),
                3 => (guest::RETIRE, Status::Ready),
                _ => panic!("sent another exchange after drain"),
            };
            assert_eq!(
                &request[..guest::HEADER_BYTES],
                &guest::header(opcode, self.exchanges, 0)
            );
            assert_eq!(&request[guest::HEADER_BYTES..], &self.binding.encode());
            reply[..guest::HEADER_BYTES].copy_from_slice(&guest::header(
                status as u8,
                self.exchanges,
                0,
            ));
            reply[guest::HEADER_BYTES..guest::BOUND_HEADER_BYTES]
                .copy_from_slice(&self.binding.encode());
            Some(Delivery {
                sender: peer,
                bytes: guest::BOUND_HEADER_BYTES,
            })
        }

        fn abandon(&mut self) {
            panic!("caller dropped lease before draining it");
        }
    }

    #[test]
    fn missing_owner_precedes_transport_and_preserves_output() {
        let service = TorMetadataService::new(ObjectId(1));
        let mut caps = CapabilitySpace::<3>::new();
        let expected = Selection {
            endpoint: ObjectId(1),
            consumer: ObjectId(2),
            attempt: NonZeroU64::MIN,
            circuit: NonZeroU64::MIN,
            operation: StreamOperation {
                provider_generation: NonZeroU64::MIN,
                stream: NonZeroU64::MIN,
                operation: NonZeroU64::MIN,
                scratch: NonZeroU64::MIN,
            },
            started: Instant::now(),
            budget: Duration::from_secs(1),
        };
        let mut output = [31; 8];
        for (id, rights, failure) in [
            (1, Rights::READ, ReadError::Unavailable),
            (2, Rights::READ, ReadError::Denied),
            (1, Rights::WRITE, ReadError::Denied),
        ] {
            let cap = caps.insert(ObjectId(id), rights).unwrap();
            assert_eq!(
                service.consume_release::<3, CancelLink>(&caps, cap, expected, None, &mut output),
                Err(failure.clone())
            );
            assert_eq!(service.read_release(&caps, cap, &mut output), Err(failure));
            assert_eq!(output, [31; 8]);
        }
    }
    #[test]
    fn selection_checks_every_binding_without_issuing_a_stream() {
        let base = Selection {
            endpoint: ObjectId(7),
            consumer: ObjectId(9),
            attempt: NonZeroU64::MIN,
            circuit: NonZeroU64::MIN,
            operation: StreamOperation {
                provider_generation: NonZeroU64::MIN,
                stream: NonZeroU64::MIN,
                operation: NonZeroU64::MIN,
                scratch: NonZeroU64::MIN,
            },
            started: Instant::now(),
            budget: Duration::from_secs(30),
        };
        let other = NonZeroU64::new(2).unwrap();
        let binding = Binding {
            operation: base.operation,
            circuit: base.circuit,
        };
        assert_eq!(base.require(base.endpoint, base, binding), Ok(()));
        for changed in [
            Selection {
                endpoint: ObjectId(8),
                ..base
            },
            Selection {
                consumer: ObjectId(10),
                ..base
            },
            Selection {
                attempt: other,
                ..base
            },
            Selection {
                circuit: other,
                ..base
            },
            Selection {
                budget: Duration::from_secs(31),
                ..base
            },
        ] {
            assert_eq!(
                base.require(base.endpoint, changed, binding),
                Err(ReadError::Denied)
            );
        }
        for operation in [
            StreamOperation {
                provider_generation: other,
                ..base.operation
            },
            StreamOperation {
                stream: other,
                ..base.operation
            },
            StreamOperation {
                operation: other,
                ..base.operation
            },
            StreamOperation {
                scratch: other,
                ..base.operation
            },
        ] {
            assert_eq!(
                base.require(
                    base.endpoint,
                    base,
                    Binding {
                        operation,
                        ..binding
                    }
                ),
                Err(ReadError::Denied)
            );
        }
    }

    #[test]
    fn expired_request_keeps_its_lease_until_exact_cancellation_drains() {
        let endpoint = ObjectId(1);
        let id = NonZeroU64::MIN;
        let binding = Binding {
            circuit: id,
            operation: StreamOperation {
                provider_generation: id,
                stream: id,
                operation: id,
                scratch: id,
            },
        };
        let expected = Selection {
            endpoint,
            consumer: ObjectId(2),
            attempt: id,
            circuit: binding.circuit,
            operation: binding.operation,
            started: Instant::now(),
            budget: Duration::ZERO,
        };
        let wrong_circuit = Selection {
            circuit: NonZeroU64::new(2).unwrap(),
            ..expected
        };
        let service = TorMetadataService::new(endpoint);
        let mut caps = CapabilitySpace::<1>::new();
        let read = caps.insert(endpoint, Rights::READ).unwrap();
        let peer = Peer::from_task_token(8 << 32).unwrap();
        let mut output = [31; 8];

        // Let the acquire reply authenticate the real circuit even if the
        // accompanying local selection says otherwise.
        let mut misbound = guest::acquire(
            CancelLink {
                binding,
                exchanges: 0,
            },
            peer,
            binding,
            wrong_circuit,
        )
        .unwrap();
        assert_eq!(
            service.consume_release(&caps, read, wrong_circuit, Some(&mut misbound), &mut output),
            Err(ReadError::Denied)
        );
        assert_eq!(
            service.poll_cancel_release(&caps, read, wrong_circuit, &mut misbound),
            Err(ReadError::Denied)
        );
        // The holder still owns cleanup via the exact acquired stream.
        assert_eq!(
            misbound.with_guest_stream(GuestStream::poll_retire),
            Ok(Poll::Pending)
        );
        assert_eq!(
            misbound.with_guest_stream(GuestStream::poll_retire),
            Ok(Poll::Ready(()))
        );

        let mut lease = guest::acquire(
            CancelLink {
                binding,
                exchanges: 0,
            },
            peer,
            binding,
            expected,
        )
        .unwrap();
        assert_eq!(
            service.consume_release(&caps, read, expected, Some(&mut lease), &mut output),
            Err(ReadError::Unavailable)
        );
        assert_eq!(
            service.poll_cancel_release(&caps, read, expected, &mut lease),
            Ok(Poll::Pending)
        );
        assert_eq!(
            lease.with_guest_stream(|stream| stream.poll_read(&mut output)),
            Err(guest::Error::Retired)
        );
        let reset_budget = Selection {
            budget: Duration::from_secs(1),
            ..expected
        };
        assert_eq!(
            service.poll_cancel_release(&caps, read, reset_budget, &mut lease),
            Err(ReadError::Denied)
        );
        assert_eq!(
            service.poll_cancel_release(&caps, read, expected, &mut lease),
            Ok(Poll::Ready(()))
        );
        assert_eq!(output, [31; 8]);
    }
}
