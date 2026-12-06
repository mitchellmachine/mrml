//! Consumer side of a future owner-issued stream. There is no issuer in this revision.
use super::{ReadError, TorMetadataService};
use mrml_kernel::{Capability, CapabilitySpace, ObjectId};
use core::{num::NonZeroU64, time::Duration};
use mrml_runtime::Instant;
use mrml_network_lease::StreamOperation;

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
        &self, endpoint: ObjectId, issued: Self, admitted_operation: StreamOperation,
    ) -> Result<(), ReadError> {
        if self.endpoint != endpoint || *self != issued || self.operation != admitted_operation {
            return Err(ReadError::Denied);
        }
        self.check_deadline()
    }

    fn check_deadline(&self) -> Result<(), ReadError> {
        if self.started.elapsed() >= self.budget {
            return Err(ReadError::Unavailable);
        }
        Ok(())
    }
}

/// The Network contract owns the bound stream until consumption.
pub type AdmittedStream<S> = mrml_network_lease::UpdateStreamLease<S, Selection>;

impl TorMetadataService {
    pub fn consume_release<const N: usize, S>(
        &self,
        caps: &CapabilitySpace<N>,
        read: Capability,
        expected: Selection,
        admitted: Option<AdmittedStream<S>>,
        _output: &mut [u8],
    ) -> Result<usize, ReadError> {
        self.authorize_read(caps, read)?;
        let admitted = admitted.ok_or(ReadError::Unavailable)?;
        expected.require(self.endpoint, *admitted.binding(), admitted.operation())?;
        // No provider or owner-approved destination policy is installed.
        Err(ReadError::Unavailable)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use mrml_kernel::Rights;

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
                service.consume_release::<3, ()>(&caps, cap, expected, None, &mut output),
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
        assert_eq!(base.require(base.endpoint, base, base.operation), Ok(()));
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
            assert_eq!(base.require(base.endpoint, changed, base.operation), Err(ReadError::Denied));
        }
        for operation in [
            StreamOperation { provider_generation: other, ..base.operation },
            StreamOperation { stream: other, ..base.operation },
            StreamOperation { operation: other, ..base.operation },
            StreamOperation { scratch: other, ..base.operation },
        ] {
            assert_eq!(base.require(base.endpoint, base, operation), Err(ReadError::Denied));
        }
        let expired = Selection {
            budget: Duration::ZERO,
            ..base
        };
        assert_eq!(
            expired.require(expired.endpoint, expired, expired.operation),
            Err(ReadError::Unavailable)
        );
    }
}
