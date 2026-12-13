//! Inert model of the ordinary KVM owner's explicit release order.
//! The tokens represent custody only in this fixture and carry no native
//! handles, mapping addresses, launch identity, or retirement authority.

extern crate std;

use self::std::vec::Vec;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Operation {
    UnmapRun(usize),
    CloseVcpu(usize),
    CloseVm,
    UnmapSlot(usize),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Failure {
    Reported(i32),
    Unobserved,
}

#[derive(Debug)]
struct Descriptor;

#[derive(Debug)]
struct Mapping;

trait ReleaseOperations {
    fn close_once(&mut self, operation: Operation, fd: Descriptor) -> Result<(), Failure>;
    fn unmap(&mut self, operation: Operation, mapping: &Mapping) -> Result<(), Failure>;
}

#[derive(Debug, Eq, PartialEq)]
struct StoppedAt {
    operation: Operation,
    failure: Failure,
}

// A failed unmap keeps the range in the owner. The failed step identifies
// the unconfirmed range, and later ranges are still pending.
fn unmap(
    mapping: &mut Option<Mapping>,
    operation: Operation,
    operations: &mut impl ReleaseOperations,
) -> Result<(), StoppedAt> {
    if let Some(range) = mapping.as_ref() {
        operations
            .unmap(operation, range)
            .map_err(|failure| StoppedAt { operation, failure })?;
        *mapping = None;
    }
    Ok(())
}

// Remove the token before attempting close, including on a reported error.
// The descriptor number can already have been reused by the time it returns.
fn close_once(
    descriptor: &mut Option<Descriptor>,
    operation: Operation,
    operations: &mut impl ReleaseOperations,
) -> Result<(), StoppedAt> {
    if let Some(fd) = descriptor.take() {
        operations
            .close_once(operation, fd)
            .map_err(|failure| StoppedAt { operation, failure })?;
    }
    Ok(())
}

#[derive(Debug)]
struct Vcpu {
    run: Option<Mapping>,
    fd: Option<Descriptor>,
}

impl Vcpu {
    fn release(
        &mut self,
        index: usize,
        operations: &mut impl ReleaseOperations,
    ) -> Result<(), StoppedAt> {
        unmap(&mut self.run, Operation::UnmapRun(index), operations)?;
        close_once(&mut self.fd, Operation::CloseVcpu(index), operations)
    }
}

#[derive(Debug)]
struct OwnedResources<const N: usize> {
    primary: Vcpu,
    secondary: Option<Vcpu>,
    vm_fd: Option<Descriptor>,
    owned_slots: [Option<Mapping>; N],
}

struct StoppedBackend<const N: usize>(OwnedResources<N>);

#[derive(Debug)]
struct Incomplete<const N: usize> {
    stopped_at: StoppedAt,
    retained: OwnedResources<N>,
}

impl<const N: usize> StoppedBackend<N> {
    fn release(mut self, operations: &mut impl ReleaseOperations) -> Result<(), Incomplete<N>> {
        self.try_release(operations)
            .map_err(|stopped_at| Incomplete {
                stopped_at,
                retained: self.0,
            })
    }

    fn try_release(&mut self, operations: &mut impl ReleaseOperations) -> Result<(), StoppedAt> {
        let resources = &mut self.0;
        resources.primary.release(0, operations)?;
        if let Some(secondary) = resources.secondary.as_mut() {
            secondary.release(1, operations)?;
        }
        close_once(&mut resources.vm_fd, Operation::CloseVm, operations)?;
        for (index, slot) in resources.owned_slots.iter_mut().enumerate() {
            unmap(slot, Operation::UnmapSlot(index), operations)?;
        }
        Ok(())
    }
}

#[derive(Default)]
struct Recorder {
    history: Vec<Operation>,
    fault: Option<(Operation, Failure)>,
}

impl Recorder {
    fn fail_at(operation: Operation, failure: Failure) -> Self {
        Self {
            fault: Some((operation, failure)),
            ..Self::default()
        }
    }

    fn record(&mut self, operation: Operation) -> Result<(), Failure> {
        self.history.push(operation);
        match self.fault {
            Some((step, failure)) if step == operation => Err(failure),
            _ => Ok(()),
        }
    }
}

impl ReleaseOperations for Recorder {
    fn close_once(&mut self, operation: Operation, _fd: Descriptor) -> Result<(), Failure> {
        self.record(operation)
    }

    fn unmap(&mut self, operation: Operation, _mapping: &Mapping) -> Result<(), Failure> {
        self.record(operation)
    }
}

fn stopped_backend(with_secondary: bool) -> StoppedBackend<3> {
    let vcpu = || Vcpu {
        run: Some(Mapping),
        fd: Some(Descriptor),
    };
    StoppedBackend(OwnedResources {
        primary: vcpu(),
        secondary: with_secondary.then(vcpu),
        vm_fd: Some(Descriptor),
        owned_slots: [Some(Mapping), None, Some(Mapping)],
    })
}

#[test]
fn completes_every_owned_operation_in_native_order() {
    let mut operations = Recorder::default();
    stopped_backend(true).release(&mut operations).unwrap();
    assert_eq!(
        operations.history,
        [
            Operation::UnmapRun(0),
            Operation::CloseVcpu(0),
            Operation::UnmapRun(1),
            Operation::CloseVcpu(1),
            Operation::CloseVm,
            Operation::UnmapSlot(0),
            Operation::UnmapSlot(2)
        ],
    );
}

#[test]
fn unobserved_unmap_keeps_the_range_and_pending_resources() {
    let step = Operation::UnmapRun(0);
    let mut operations = Recorder::fail_at(step, Failure::Unobserved);
    let partial = stopped_backend(true).release(&mut operations).unwrap_err();
    assert_eq!(
        partial.stopped_at,
        StoppedAt {
            operation: step,
            failure: Failure::Unobserved
        }
    );
    assert!(partial.retained.primary.run.is_some());
    assert!(partial.retained.primary.fd.is_some());
    assert!(partial.retained.secondary.is_some());
    assert!(partial.retained.vm_fd.is_some());
    assert!(partial.retained.owned_slots[0].is_some());
    drop(partial);
    assert_eq!(operations.history, [step]);
}

#[test]
fn reported_vcpu_close_error_consumes_the_descriptor_without_a_retry() {
    let step = Operation::CloseVcpu(0);
    let failure = Failure::Reported(4);
    let mut operations = Recorder::fail_at(step, failure);
    let partial = stopped_backend(true).release(&mut operations).unwrap_err();
    assert_eq!(
        partial.stopped_at,
        StoppedAt {
            operation: step,
            failure
        }
    );
    assert!(partial.retained.primary.run.is_none());
    assert!(partial.retained.primary.fd.is_none());
    assert!(partial.retained.secondary.is_some());
    assert!(partial.retained.vm_fd.is_some());
    drop(partial);
    assert_eq!(operations.history, [Operation::UnmapRun(0), step]);
}

#[test]
fn unobserved_vm_close_disarms_the_descriptor_and_preserves_backing() {
    let step = Operation::CloseVm;
    let mut operations = Recorder::fail_at(step, Failure::Unobserved);
    let partial = stopped_backend(false).release(&mut operations).unwrap_err();
    assert_eq!(
        partial.stopped_at,
        StoppedAt {
            operation: step,
            failure: Failure::Unobserved
        }
    );
    assert!(partial.retained.primary.fd.is_none());
    assert!(partial.retained.vm_fd.is_none());
    assert!(partial.retained.owned_slots[0].is_some());
    assert!(partial.retained.owned_slots[2].is_some());
    drop(partial);
    assert_eq!(
        operations.history,
        [Operation::UnmapRun(0), Operation::CloseVcpu(0), step]
    );
}

#[test]
fn late_slot_failure_preserves_that_mapping_without_reopening_finished_steps() {
    let step = Operation::UnmapSlot(2);
    let failure = Failure::Reported(22);
    let mut operations = Recorder::fail_at(step, failure);
    let partial = stopped_backend(false).release(&mut operations).unwrap_err();
    assert_eq!(
        partial.stopped_at,
        StoppedAt {
            operation: step,
            failure
        }
    );
    assert!(partial.retained.vm_fd.is_none());
    assert!(partial.retained.owned_slots[0].is_none());
    assert!(partial.retained.owned_slots[2].is_some());
    drop(partial);
    assert_eq!(
        operations.history,
        [
            Operation::UnmapRun(0),
            Operation::CloseVcpu(0),
            Operation::CloseVm,
            Operation::UnmapSlot(0),
            step
        ],
    );
}
