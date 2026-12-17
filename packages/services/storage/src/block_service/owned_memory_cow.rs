//! Bounded COW bytes under one already admitted, in-process block service.
//!
//! The constructor consumes the service and its original READ session. It
//! creates no grant and accepts only owned memory. No native block provider
//! supplies these bytes, so this owner cannot attest to mounted media.

use core::cell::RefCell;
use core::convert::Infallible;

use super::{
    BlockDeviceDescriptor, BlockRights, BlockService, BlockServiceError, BlockSessionHandle,
    StoragePrincipal, validate_transfer,
};
use crate::provider_owned_generation::MAX_PROVIDER_OWNED_BYTES;
use crate::recovery::ExactMetadataReader;
use crate::MetadataPointer;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum OwnedMemoryCowError {
    Session(BlockServiceError<Infallible>),
    Geometry,
    Busy,
    Capacity,
    GenerationExhausted,
    InvalidRange,
}

struct Generation<const N: usize> {
    bytes: [u8; N],
    number: u64,
    readers: usize,
}

struct Generations<const N: usize> {
    slots: [Option<Generation<N>>; 3],
    active: usize,
    next: u64,
}

/// In-memory data ownership with three complete fixed-capacity generations.
///
/// The original already-admitted BlockService is moved here. A separate
/// writer session must have been admitted before the move. Neither a caller
/// supplied digest nor a matching device ID grants a mounted-file lease.
pub struct OwnedMemoryCowBlock<const N: usize, const SESSIONS: usize> {
    service: RefCell<BlockService<1, SESSIONS>>,
    descriptor: BlockDeviceDescriptor,
    original_read: BlockSessionHandle,
    read_owner: StoragePrincipal,
    generations: RefCell<Generations<N>>,
}

/// One noncopyable old or current generation. Reads recheck the original
/// session; dropping this in-memory guard releases its exact reader count.
#[must_use = "the original generation remains retained until this read ends"]
pub struct OwnedMemoryCowRead<'a, const N: usize, const SESSIONS: usize> {
    owner: &'a OwnedMemoryCowBlock<N, SESSIONS>,
    slot: usize,
    generation: u64,
}

impl<const N: usize, const SESSIONS: usize> OwnedMemoryCowBlock<N, SESSIONS> {
    /// Consumes a real in-process BlockService and its existing READ grant.
    /// Failure returns the same service and original bytes to the caller.
    pub fn from_admitted(
        service: BlockService<1, SESSIONS>,
        original_read: BlockSessionHandle,
        read_owner: StoragePrincipal,
        bytes: [u8; N],
    ) -> Result<Self, (OwnedMemoryCowError, BlockService<1, SESSIONS>, [u8; N])> {
        let descriptor = match service.authorized_read_descriptor(original_read, read_owner) {
            Ok(descriptor) => descriptor,
            Err(error) => {
                return Err((OwnedMemoryCowError::Session(error), service, bytes));
            }
        };
        let block_bytes = usize::try_from(descriptor.block_size()).ok();
        if N == 0
            || N > MAX_PROVIDER_OWNED_BYTES
            || block_bytes.is_none_or(|size| size == 0 || !N.is_multiple_of(size))
            || usize::try_from(descriptor.block_count()).ok()
                != block_bytes.map(|size| N / size)
        {
            return Err((OwnedMemoryCowError::Geometry, service, bytes));
        }
        Ok(Self {
            service: RefCell::new(service),
            descriptor,
            original_read,
            read_owner,
            generations: RefCell::new(Generations {
                slots: [
                    Some(Generation { bytes, number: 1, readers: 0 }),
                    None,
                    None,
                ],
                active: 0,
                next: 1,
            }),
        })
    }

    /// Pins the active complete image before recovery or file verification.
    pub fn pin(&self) -> Result<OwnedMemoryCowRead<'_, N, SESSIONS>, OwnedMemoryCowError> {
        self.check_original_read()?;
        let mut generations = self.generations.try_borrow_mut()
            .map_err(|_| OwnedMemoryCowError::Busy)?;
        let slot = generations.active;
        let active = generations.slots[slot].as_mut().ok_or(OwnedMemoryCowError::Busy)?;
        active.readers = active.readers.checked_add(1).ok_or(OwnedMemoryCowError::Capacity)?;
        let generation = active.number;
        Ok(OwnedMemoryCowRead { owner: self, slot, generation })
    }

    /// Publishes a complete successor through an independently admitted WRITE
    /// session. The old image remains in its slot while any reader pins it.
    /// On refusal the proposed bytes remain owned by the caller.
    pub fn publish(
        &self,
        writer: BlockSessionHandle,
        writer_owner: StoragePrincipal,
        successor: [u8; N],
    ) -> Result<u64, (OwnedMemoryCowError, [u8; N])> {
        let service = match self.service.try_borrow() {
            Ok(service) => service,
            Err(_) => return Err((OwnedMemoryCowError::Busy, successor)),
        };
        let descriptor = match service.authorize::<Infallible>(
            writer, writer_owner, BlockRights::WRITE
        ) {
            Ok(descriptor) => descriptor,
            Err(error) => return Err((OwnedMemoryCowError::Session(error), successor)),
        };
        if descriptor != self.descriptor {
            return Err((OwnedMemoryCowError::Session(BlockServiceError::Denied), successor));
        }
        drop(service);
        let mut generations = match self.generations.try_borrow_mut() {
            Ok(generations) => generations,
            Err(_) => return Err((OwnedMemoryCowError::Busy, successor)),
        };
        // Prefer an unused slot, then recycle an inactive generation only after
        // its last reader has released it. The active image is never replaced
        // before the complete successor is ready.
        let destination = generations.slots.iter().enumerate()
            .find(|(index, slot)| *index != generations.active && slot.is_none())
            .or_else(|| generations.slots.iter().enumerate().find(|(index, slot)| {
                *index != generations.active
                    && slot.as_ref().is_some_and(|generation| generation.readers == 0)
            }))
            .map(|(index, _)| index);
        let Some(destination) = destination else {
            return Err((OwnedMemoryCowError::Capacity, successor));
        };
        let Some(next) = generations.next.checked_add(1) else {
            return Err((OwnedMemoryCowError::GenerationExhausted, successor));
        };
        generations.slots[destination] = Some(Generation {
            bytes: successor,
            number: next,
            readers: 0,
        });
        generations.active = destination;
        generations.next = next;
        Ok(next)
    }

    /// Clears inactive generations whose last reads have ended.
    pub fn reclaim_inactive(&self) -> Result<bool, OwnedMemoryCowError> {
        let mut generations = self.generations.try_borrow_mut()
            .map_err(|_| OwnedMemoryCowError::Busy)?;
        let active = generations.active;
        let mut reclaimed = false;
        for (index, slot) in generations.slots.iter_mut().enumerate() {
            if index != active && slot.as_ref().is_some_and(|generation| generation.readers == 0) {
                reclaimed |= slot.take().is_some();
            }
        }
        Ok(reclaimed)
    }

    /// Revocation affects later reads, including an already pinned view.
    /// It does not silently release the generation or create a new grant.
    pub fn revoke_original_read(&self) -> Result<usize, OwnedMemoryCowError> {
        let mut service = self.service.try_borrow_mut()
            .map_err(|_| OwnedMemoryCowError::Busy)?;
        service.revoke(self.original_read, self.read_owner)
            .map_err(OwnedMemoryCowError::Session)
    }

    fn check_original_read(&self) -> Result<(), OwnedMemoryCowError> {
        let service = self.service.try_borrow().map_err(|_| OwnedMemoryCowError::Busy)?;
        let descriptor = service.authorized_read_descriptor(self.original_read, self.read_owner)
            .map_err(OwnedMemoryCowError::Session)?;
        if descriptor != self.descriptor {
            return Err(OwnedMemoryCowError::Session(BlockServiceError::Denied));
        }
        Ok(())
    }
}

impl<const N: usize, const SESSIONS: usize> OwnedMemoryCowRead<'_, N, SESSIONS> {
    pub const fn generation(&self) -> u64 {
        self.generation
    }

    /// Reads one exact block range from the pinned image, never the successor.
    pub fn read(&self, block: u64, output: &mut [u8]) -> Result<(), OwnedMemoryCowError> {
        output.fill(0);
        self.owner.check_original_read()?;
        validate_transfer::<Infallible>(self.owner.descriptor, block, output.len())
            .map_err(|_| OwnedMemoryCowError::InvalidRange)?;
        let generations = self.owner.generations.try_borrow()
            .map_err(|_| OwnedMemoryCowError::Busy)?;
        let slot = generations.slots[self.slot].as_ref().ok_or(OwnedMemoryCowError::Busy)?;
        if slot.number != self.generation || slot.readers == 0 {
            return Err(OwnedMemoryCowError::Busy);
        }
        let block_bytes = usize::try_from(self.owner.descriptor.block_size())
            .map_err(|_| OwnedMemoryCowError::InvalidRange)?;
        let start = usize::try_from(block).ok()
            .and_then(|block| block.checked_mul(block_bytes))
            .ok_or(OwnedMemoryCowError::InvalidRange)?;
        let end = start.checked_add(output.len()).ok_or(OwnedMemoryCowError::InvalidRange)?;
        let source = slot.bytes.get(start..end).ok_or(OwnedMemoryCowError::InvalidRange)?;
        output.copy_from_slice(source);
        Ok(())
    }

    /// Local memory release is infallible; installed provider retirement is a
    /// separate unimplemented operation with different evidence requirements.
    pub fn release(self) {
        drop(self);
    }
}

impl<const N: usize, const SESSIONS: usize> Drop for OwnedMemoryCowRead<'_, N, SESSIONS> {
    fn drop(&mut self) {
        let mut generations = self.owner.generations.borrow_mut();
        let slot = generations.slots[self.slot].as_mut()
            .expect("pinned in-memory generation remains in its owner");
        debug_assert_eq!(slot.number, self.generation);
        slot.readers -= 1;
    }
}

impl<const N: usize, const SESSIONS: usize> ExactMetadataReader
    for &OwnedMemoryCowRead<'_, N, SESSIONS>
{
    type Error = OwnedMemoryCowError;

    fn read_exact_metadata(
        &mut self,
        pointer: MetadataPointer,
        output: &mut [u8],
    ) -> Result<(), Self::Error> {
        self.read(pointer.block(), output)
    }
}
