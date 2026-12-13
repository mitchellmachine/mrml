//! Transfer slot zero in each of two exclusive, never-entered VMs.
use super::*;
use mrml_config::RecoveredStoppedWorkloads;

mod slot_pair;
use slot_pair::SlotPair;

#[cfg(feature = "hosted-network-refusal-fixture")]
mod network_refusal;
#[cfg(feature = "hosted-network-refusal-fixture")]
pub use network_refusal::{check_registered_image_refusal, check_slot_zero_pair_refusal};

struct EmptyStoppedVm {
    // Drop the vCPU descriptor before the VM. Neither descriptor is lent.
    _vcpu: OwnedFd,
    vm: KvmVm,
}

impl EmptyStoppedVm {
    fn new(system: &KvmSystem) -> Result<Self, KvmError> {
        let vm = system.create_vm()?;
        let vcpu = vm.stopped_vcpu_fd(0)?;
        Ok(Self { _vcpu: vcpu, vm })
    }
}

struct Resources<C> {
    vms: [EmptyStoppedVm; 2],
    images: [RegisteredImage; 2],
    // Drop only after both VM owners and both erased workload allocations.
    _config: C,
}

impl<C> Resources<C> {
    fn install(&self, index: usize) -> Result<(), KvmError> {
        self.vms[index].vm.register_memory(self.images[index].region)
    }

    fn detach(&self, index: usize) -> Result<(), KvmError> {
        self.vms[index].vm.register_memory(KvmMemoryRegion::removal(0)?)
    }
}

pub enum StoppedWorkloadTransferError<C> {
    Withdrawn(KvmError),
    Retained(RetainedWorkloadSlots<C>),
}

/// Cleanup-only owner. Abandonment keeps every uncertain mapping's resources
/// quarantined. Retry cannot install a slot, run a vCPU or report placement.
#[must_use]
pub struct RetainedWorkloadSlots<C> {
    pair: SlotPair<Resources<C>>,
    pub operation_error: Option<KvmError>,
    pub cleanup_error: KvmError,
}

impl<C> RetainedWorkloadSlots<C> {
    pub fn retry_withdrawal(mut self) -> Result<(), Self> {
        match self.pair.withdraw(Resources::detach) {
            Ok(()) => Ok(()),
            Err(error) => {
                self.cleanup_error = error;
                Err(self)
            }
        }
    }
}

/// Both prepared allocations and the recovered Config owner travel together.
/// Preparation needs no KVM system, and registration consumes the pair by value.
#[must_use]
pub struct PreparedWorkloadSlots<C> {
    images: [RegisteredImage; 2],
    bindings: [StoppedServiceBinding; 2],
    owner: C,
}

impl<C> PreparedWorkloadSlots<C> {
    /// Prepare private copies without a KVM handle. A refusal carries the
    /// original handoff after all scratch has been disposed of.
    pub fn from_recovered(
        recovered: RecoveredStoppedWorkloads<C>,
    ) -> Result<Self, (KvmError, RecoveredStoppedWorkloads<C>)> {
        let ((images, bindings), owner) = recovered.try_prepare(|custody| {
            let prepared = PreparedStoppedWorkloads::prepare(custody)?;
            let bindings = prepared.custody.members().each_ref().map(|member| {
                let image = member.image();
                StoppedServiceBinding {
                    service: image.spec(), digest: *image.digest(), staging_object: image.object(),
                    guest_ram: member.ram(), vcpu: member.vcpu(),
                }
            });
            Ok((prepared.images, bindings))
        })?;
        Ok(Self { images, bindings, owner })
    }
}

impl KvmSystem {
    /// Bind exactly the existing allocations. The Config owner keeps the two
    /// independent supervisor leases for slots 1–4 through confirmed withdrawal.
    pub fn with_recovered_workload_slots<C, T>(
        &self, prepared: PreparedWorkloadSlots<C>,
        inspect: impl FnOnce([&StoppedServiceBinding; 2]) -> Result<T, KvmError>,
    ) -> Result<T, StoppedWorkloadTransferError<C>> {
        use StoppedWorkloadTransferError::{Retained, Withdrawn};
        if Self::extension(&self.file, KVM_CAP_READONLY_MEM) < 1 {
            return Err(Withdrawn(KvmError::UnsupportedCapability(KVM_CAP_READONLY_MEM)));
        }
        let PreparedWorkloadSlots { images, bindings, owner } = prepared;
        // Create both never-entered owners before the first slot registration.
        let vms = [EmptyStoppedVm::new(self).map_err(Withdrawn)?, EmptyStoppedVm::new(self).map_err(Withdrawn)?];
        let mut pair = SlotPair::new(Resources { vms, images, _config: owner });
        let operation = pair.install(Resources::install).and_then(|()| inspect(bindings.each_ref()));
        match pair.withdraw(Resources::detach) {
            Ok(()) => operation.map_err(Withdrawn),
            Err(cleanup_error) => Err(Retained(RetainedWorkloadSlots {
                pair, operation_error: operation.err(), cleanup_error,
            })),
        }
    }
}
