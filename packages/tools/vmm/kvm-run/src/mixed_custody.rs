//! Unpublished KVM image custody. Both reservations and the recovered guard
//! stay borrowed through inspection; there is no vCPU, IPC or device grant.
use mrml_config::PreparedMixedPair;
use mrml_kernel::{
    Capability, CapabilitySpace, MemoryObjectId, MemoryPoolId, MemoryPoolTable,
    MemoryResourceError, MicrovmGuestRamError, PAGE_SIZE, PreparedMicrovmGuestRam,
    prepare_microvm_guest_ram, reserve_microvm_guest_ram,
};
use mrml_kvm::{KvmError, KvmSystem};

pub mod boot;

#[derive(Debug, PartialEq)]
pub enum CustodyError {
    Budget(MemoryResourceError),
    Prepare(MicrovmGuestRamError),
    Backend(KvmError),
    /// Retain the exact object and owner capability if retirement needs a retry.
    Retirement([Option<(MemoryObjectId, Capability, MemoryResourceError)>; 4]),
}

struct ImageCharges<'a, const P: usize, const O: usize, const M: usize, const C: usize> {
    table: &'a mut MemoryPoolTable<P, O, M>,
    caps: &'a mut CapabilitySpace<C>,
    pool: MemoryPoolId,
    grant: Capability,
    objects: [Option<(MemoryObjectId, Capability)>; 4],
}

impl<const P: usize, const O: usize, const M: usize, const C: usize> ImageCharges<'_, P, O, M, C> {
    fn reserve(
        &mut self,
        slot: usize,
        bytes: usize,
    ) -> Result<PreparedMicrovmGuestRam, CustodyError> {
        let pages = (bytes as u64).div_ceil(PAGE_SIZE);
        let (ram, handle) =
            reserve_microvm_guest_ram(self.table, self.pool, self.grant, pages, self.caps)
                .map_err(CustodyError::Budget)?;
        self.objects[slot] = Some((ram.object(), handle));
        prepare_microvm_guest_ram(self.table, ram, handle, self.caps).map_err(CustodyError::Prepare)
    }

    fn retire(&mut self) -> Result<(), CustodyError> {
        let mut retained = [None; 4];
        for (index, slot) in self.objects.iter_mut().enumerate().rev() {
            if let Some((id, handle)) = slot.take() {
                if let Err(cause) = self.table.release_object(id, handle, self.caps) {
                    retained[index] = Some((id, handle, cause));
                }
            }
        }
        if retained.iter().any(Option::is_some) {
            return Err(CustodyError::Retirement(retained));
        }
        Ok(())
    }
}

impl<const P: usize, const O: usize, const M: usize, const C: usize> Drop
    for ImageCharges<'_, P, O, M, C>
{
    fn drop(&mut self) {
        // Also runs after the inner native scopes have unwound on a panic.
        let _ = self.retire();
    }
}

/// Visit the two distinct read-only VM mappings while the original recovered
/// owner holds both slots. The ledger and its capability space are exclusively
/// borrowed until both VMs close and their private charges are retired.
pub fn with_private_pair<R, const P: usize, const O: usize, const M: usize, const C: usize>(
    system: &KvmSystem,
    pair: &PreparedMixedPair<'_, '_>,
    table: &mut MemoryPoolTable<P, O, M>,
    pool: MemoryPoolId,
    grant: Capability,
    caps: &mut CapabilitySpace<C>,
    visit: impl FnOnce() -> R,
) -> Result<R, CustodyError> {
    let (client, client_entry) = pair.application_image();
    let (service, service_entry) = pair.service_image();
    let mut charges = ImageCharges {
        table,
        caps,
        pool,
        grant,
        objects: [None; 4],
    };
    let outcome = (|| {
        let mut first_ram = charges.reserve(0, client.len())?;
        system
            .with_private_image(
                pair.application().1,
                client_entry,
                &mut first_ram,
                |first| {
                    let mut second_ram = charges.reserve(1, service.len())?;
                    system
                        .with_private_image(
                            pair.service().1,
                            service_entry,
                            &mut second_ram,
                            |second| {
                                if !first.matches(client)? || !second.matches(service)? {
                                    return Err(KvmError::InvalidMapping);
                                }
                                Ok(visit())
                            },
                        )
                        .and_then(|comparison| comparison)
                        .map_err(CustodyError::Backend)
                },
            )
            .map_err(CustodyError::Backend)?
    })();
    charges.retire()?;
    outcome
}

#[cfg(test)]
mod tests;
