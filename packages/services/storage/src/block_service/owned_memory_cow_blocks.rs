//! Bounded block-level COW over one owned, immutable in-process image.
//!
//! Unchanged blocks share only the original owner's immutable bytes. Changed
//! blocks occupy fixed owned slots until no retained generation references
//! them. This is not a mounted media lease or an installed read grant.

use core::cell::RefCell;
use core::convert::Infallible;

use super::{
    BlockDeviceDescriptor, BlockRights, BlockService, BlockServiceError, BlockSessionHandle,
    OwnedMemoryCowError, StoragePrincipal, validate_transfer,
};
use crate::MetadataPointer;
use crate::provider_owned_generation::MAX_PROVIDER_OWNED_BYTES;
use crate::recovery::ExactMetadataReader;

const MAX_TRACKED_BLOCKS: usize = 256;
const MAX_CHANGED_BLOCKS: usize = 16;
const GENERATION_SLOTS: usize = 3;

#[derive(Clone, Copy)]
struct BlockGeneration {
    changes: [Option<usize>; MAX_TRACKED_BLOCKS],
    number: u64,
    readers: usize,
}

struct BlockState<const N: usize, const BLOCK_BYTES: usize, const CHANGES: usize> {
    base: [u8; N],
    changed: [Option<[u8; BLOCK_BYTES]>; CHANGES],
    generations: [Option<BlockGeneration>; GENERATION_SLOTS],
    active: usize,
    next: u64,
}

/// Owned bytes plus fixed storage for changed blocks and generation maps.
///
/// The constructor consumes an already admitted BlockService and original
/// READ session. A separately admitted WRITE session is checked on every
/// publication. Neither session authenticates a mounted backing generation.
pub struct OwnedMemoryCowBlocks<
    const N: usize,
    const BLOCK_BYTES: usize,
    const CHANGES: usize,
    const SESSIONS: usize,
> {
    service: RefCell<BlockService<1, SESSIONS>>,
    descriptor: BlockDeviceDescriptor,
    original_read: BlockSessionHandle,
    read_owner: StoragePrincipal,
    state: RefCell<BlockState<N, BLOCK_BYTES, CHANGES>>,
}

/// A noncopyable read of one exact in-memory generation.
#[must_use = "the original generation remains retained until this read ends"]
pub struct OwnedMemoryCowBlocksRead<
    'a,
    const N: usize,
    const BLOCK_BYTES: usize,
    const CHANGES: usize,
    const SESSIONS: usize,
> {
    owner: &'a OwnedMemoryCowBlocks<N, BLOCK_BYTES, CHANGES, SESSIONS>,
    slot: usize,
    generation: u64,
}

impl<const N: usize, const BLOCK_BYTES: usize, const CHANGES: usize, const SESSIONS: usize>
    OwnedMemoryCowBlocks<N, BLOCK_BYTES, CHANGES, SESSIONS>
{
    /// Returns the exact owner and bytes on refusal, without issuing a grant.
    pub fn from_admitted(
        service: BlockService<1, SESSIONS>,
        original_read: BlockSessionHandle,
        read_owner: StoragePrincipal,
        bytes: [u8; N],
    ) -> Result<Self, (OwnedMemoryCowError, BlockService<1, SESSIONS>, [u8; N])> {
        let descriptor = match service.authorized_read_descriptor(original_read, read_owner) {
            Ok(descriptor) => descriptor,
            Err(error) => return Err((OwnedMemoryCowError::Session(error), service, bytes)),
        };
        let block_count = usize::try_from(descriptor.block_count()).ok();
        if N == 0
            || N > MAX_PROVIDER_OWNED_BYTES
            || BLOCK_BYTES == 0
            || CHANGES == 0
            || CHANGES > MAX_CHANGED_BLOCKS
            || block_count.is_none_or(|count| count > MAX_TRACKED_BLOCKS)
            || usize::try_from(descriptor.block_size()).ok() != Some(BLOCK_BYTES)
            || block_count.and_then(|count| count.checked_mul(BLOCK_BYTES)) != Some(N)
        {
            return Err((OwnedMemoryCowError::Geometry, service, bytes));
        }
        Ok(Self {
            service: RefCell::new(service),
            descriptor,
            original_read,
            read_owner,
            state: RefCell::new(BlockState {
                base: bytes,
                changed: [None; CHANGES],
                generations: [
                    Some(BlockGeneration {
                        changes: [None; MAX_TRACKED_BLOCKS],
                        number: 1,
                        readers: 0,
                    }),
                    None,
                    None,
                ],
                active: 0,
                next: 1,
            }),
        })
    }

    /// Pins the current complete block map before any recovery or copy.
    pub fn pin(
        &self,
    ) -> Result<OwnedMemoryCowBlocksRead<'_, N, BLOCK_BYTES, CHANGES, SESSIONS>, OwnedMemoryCowError>
    {
        self.check_original_read()?;
        let mut state = self
            .state
            .try_borrow_mut()
            .map_err(|_| OwnedMemoryCowError::Busy)?;
        let slot = state.active;
        let generation = state.generations[slot]
            .as_mut()
            .ok_or(OwnedMemoryCowError::Busy)?;
        generation.readers = generation
            .readers
            .checked_add(1)
            .ok_or(OwnedMemoryCowError::Capacity)?;
        Ok(OwnedMemoryCowBlocksRead {
            owner: self,
            slot,
            generation: generation.number,
        })
    }

    /// Publishes one changed block without copying or accepting a whole image.
    /// Every refusal returns the proposed block and leaves the active map intact.
    pub fn publish_block(
        &self,
        writer: BlockSessionHandle,
        writer_owner: StoragePrincipal,
        block: u64,
        replacement: [u8; BLOCK_BYTES],
    ) -> Result<u64, (OwnedMemoryCowError, [u8; BLOCK_BYTES])> {
        let service = match self.service.try_borrow() {
            Ok(service) => service,
            Err(_) => return Err((OwnedMemoryCowError::Busy, replacement)),
        };
        let descriptor =
            match service.authorize::<Infallible>(writer, writer_owner, BlockRights::WRITE) {
                Ok(descriptor) => descriptor,
                Err(error) => return Err((OwnedMemoryCowError::Session(error), replacement)),
            };
        if descriptor != self.descriptor {
            return Err((
                OwnedMemoryCowError::Session(BlockServiceError::Denied),
                replacement,
            ));
        }
        if validate_transfer::<Infallible>(descriptor, block, BLOCK_BYTES).is_err() {
            return Err((OwnedMemoryCowError::InvalidRange, replacement));
        }
        drop(service);
        let block = match usize::try_from(block) {
            Ok(block) => block,
            Err(_) => return Err((OwnedMemoryCowError::InvalidRange, replacement)),
        };
        let mut state = match self.state.try_borrow_mut() {
            Ok(state) => state,
            Err(_) => return Err((OwnedMemoryCowError::Busy, replacement)),
        };
        let active = state.active;
        let destination = (0..GENERATION_SLOTS)
            .find(|&slot| slot != active && state.generations[slot].is_none())
            .or_else(|| {
                (0..GENERATION_SLOTS).find(|&slot| {
                    slot != active
                        && state.generations[slot]
                            .as_ref()
                            .is_some_and(|generation| generation.readers == 0)
                })
            });
        let Some(destination) = destination else {
            return Err((OwnedMemoryCowError::Capacity, replacement));
        };
        let change = (0..CHANGES).find(|&candidate| {
            state
                .generations
                .iter()
                .enumerate()
                .all(|(index, generation)| {
                    index == destination
                        || generation
                            .as_ref()
                            .is_none_or(|generation| !generation.changes.contains(&Some(candidate)))
                })
        });
        let Some(change) = change else {
            return Err((OwnedMemoryCowError::Capacity, replacement));
        };
        let Some(next) = state.next.checked_add(1) else {
            return Err((OwnedMemoryCowError::GenerationExhausted, replacement));
        };
        let Some(active_generation) = state.generations[active] else {
            return Err((OwnedMemoryCowError::Busy, replacement));
        };
        let mut changes = active_generation.changes;
        changes[block] = Some(change);
        state.changed[change] = Some(replacement);
        state.generations[destination] = Some(BlockGeneration {
            changes,
            number: next,
            readers: 0,
        });
        state.active = destination;
        state.next = next;
        Ok(next)
    }

    /// Drops only inactive, unpinned maps and their now-unreferenced blocks.
    pub fn reclaim_inactive(&self) -> Result<bool, OwnedMemoryCowError> {
        let mut state = self
            .state
            .try_borrow_mut()
            .map_err(|_| OwnedMemoryCowError::Busy)?;
        let active = state.active;
        let mut reclaimed = false;
        for (index, generation) in state.generations.iter_mut().enumerate() {
            if index != active
                && generation
                    .as_ref()
                    .is_some_and(|generation| generation.readers == 0)
            {
                reclaimed |= generation.take().is_some();
            }
        }
        for change in 0..CHANGES {
            if state
                .generations
                .iter()
                .flatten()
                .all(|generation| !generation.changes.contains(&Some(change)))
            {
                state.changed[change] = None;
            }
        }
        Ok(reclaimed)
    }

    /// Revocation makes even a retained pin refuse later reads.
    pub fn revoke_original_read(&self) -> Result<usize, OwnedMemoryCowError> {
        let mut service = self
            .service
            .try_borrow_mut()
            .map_err(|_| OwnedMemoryCowError::Busy)?;
        service
            .revoke(self.original_read, self.read_owner)
            .map_err(OwnedMemoryCowError::Session)
    }

    fn check_original_read(&self) -> Result<(), OwnedMemoryCowError> {
        let service = self
            .service
            .try_borrow()
            .map_err(|_| OwnedMemoryCowError::Busy)?;
        let descriptor = service
            .authorized_read_descriptor(self.original_read, self.read_owner)
            .map_err(OwnedMemoryCowError::Session)?;
        if descriptor != self.descriptor {
            return Err(OwnedMemoryCowError::Session(BlockServiceError::Denied));
        }
        Ok(())
    }
}

impl<const N: usize, const BLOCK_BYTES: usize, const CHANGES: usize, const SESSIONS: usize>
    OwnedMemoryCowBlocksRead<'_, N, BLOCK_BYTES, CHANGES, SESSIONS>
{
    pub const fn generation(&self) -> u64 {
        self.generation
    }

    /// Copies one or more blocks across the exact pinned generation map.
    pub fn read(&self, block: u64, output: &mut [u8]) -> Result<(), OwnedMemoryCowError> {
        output.fill(0);
        self.owner.check_original_read()?;
        validate_transfer::<Infallible>(self.owner.descriptor, block, output.len())
            .map_err(|_| OwnedMemoryCowError::InvalidRange)?;
        let start = usize::try_from(block).map_err(|_| OwnedMemoryCowError::InvalidRange)?;
        let state = self
            .owner
            .state
            .try_borrow()
            .map_err(|_| OwnedMemoryCowError::Busy)?;
        let generation = state.generations[self.slot]
            .as_ref()
            .ok_or(OwnedMemoryCowError::Busy)?;
        if generation.number != self.generation || generation.readers == 0 {
            return Err(OwnedMemoryCowError::Busy);
        }
        let result = (|| {
            for (offset, destination) in output.chunks_exact_mut(BLOCK_BYTES).enumerate() {
                let index = start
                    .checked_add(offset)
                    .ok_or(OwnedMemoryCowError::InvalidRange)?;
                let source = generation
                    .changes
                    .get(index)
                    .and_then(|change| match change {
                        Some(change) => state
                            .changed
                            .get(*change)
                            .and_then(Option::as_ref)
                            .map(<[u8; BLOCK_BYTES]>::as_slice),
                        None => index
                            .checked_mul(BLOCK_BYTES)
                            .and_then(|start| {
                                start.checked_add(BLOCK_BYTES).map(|end| (start, end))
                            })
                            .and_then(|(start, end)| state.base.get(start..end)),
                    })
                    .ok_or(OwnedMemoryCowError::Busy)?;
                destination.copy_from_slice(source);
            }
            Ok(())
        })();
        if result.is_err() {
            output.fill(0);
        }
        result
    }

    pub fn release(self) {
        drop(self);
    }
}

impl<const N: usize, const BLOCK_BYTES: usize, const CHANGES: usize, const SESSIONS: usize> Drop
    for OwnedMemoryCowBlocksRead<'_, N, BLOCK_BYTES, CHANGES, SESSIONS>
{
    fn drop(&mut self) {
        let mut state = self.owner.state.borrow_mut();
        let generation = state.generations[self.slot]
            .as_mut()
            .expect("pinned in-memory block generation remains owned");
        debug_assert_eq!(generation.number, self.generation);
        generation.readers -= 1;
    }
}

impl<const N: usize, const BLOCK_BYTES: usize, const CHANGES: usize, const SESSIONS: usize>
    ExactMetadataReader for &OwnedMemoryCowBlocksRead<'_, N, BLOCK_BYTES, CHANGES, SESSIONS>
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::BlockDeviceId;

    const BLOCK_BYTES: usize = 4096;
    const IMAGE_BYTES: usize = 4 * BLOCK_BYTES;

    fn principal(value: u64) -> StoragePrincipal {
        StoragePrincipal::new(value).unwrap()
    }

    fn admitted() -> (BlockService<1, 2>, BlockSessionHandle, BlockSessionHandle) {
        let descriptor =
            BlockDeviceDescriptor::new(BlockDeviceId::new(41).unwrap(), BLOCK_BYTES as u32, 4)
                .unwrap();
        let mut service = BlockService::<1, 2>::new();
        service.register_device(descriptor).unwrap();
        let reader = service
            .grant(descriptor.id(), principal(7), BlockRights::READ)
            .unwrap();
        let writer = service
            .grant(descriptor.id(), principal(8), BlockRights::WRITE)
            .unwrap();
        (service, reader, writer)
    }

    #[test]
    fn short_overlapping_and_disjoint_writes_keep_every_retained_view() {
        let (service, reader, writer) = admitted();
        let owner = OwnedMemoryCowBlocks::<IMAGE_BYTES, BLOCK_BYTES, 3, 2>::from_admitted(
            service,
            reader,
            principal(7),
            [0x10; IMAGE_BYTES],
        )
        .ok()
        .unwrap();
        let original = owner.pin().unwrap();
        assert_eq!(
            owner.publish_block(writer, principal(8), 1, [0x21; BLOCK_BYTES]),
            Ok(2)
        );
        let intermediate = owner.pin().unwrap();
        assert_eq!(
            owner.publish_block(writer, principal(8), 2, [0x32; BLOCK_BYTES]),
            Ok(3)
        );
        let current = owner.pin().unwrap();

        let mut crossing = [0; 2 * BLOCK_BYTES];
        original.read(1, &mut crossing).unwrap();
        assert_eq!(crossing, [0x10; 2 * BLOCK_BYTES]);
        intermediate.read(1, &mut crossing).unwrap();
        assert_eq!(&crossing[..BLOCK_BYTES], &[0x21; BLOCK_BYTES]);
        assert_eq!(&crossing[BLOCK_BYTES..], &[0x10; BLOCK_BYTES]);
        current.read(1, &mut crossing).unwrap();
        assert_eq!(&crossing[..BLOCK_BYTES], &[0x21; BLOCK_BYTES]);
        assert_eq!(&crossing[BLOCK_BYTES..], &[0x32; BLOCK_BYTES]);

        let refused = owner
            .publish_block(writer, principal(8), 1, [0x41; BLOCK_BYTES])
            .unwrap_err();
        assert_eq!(
            refused,
            (OwnedMemoryCowError::Capacity, [0x41; BLOCK_BYTES])
        );
        assert_eq!(owner.reclaim_inactive(), Ok(false));
        current.release();
        intermediate.release();
        assert_eq!(
            owner.publish_block(writer, principal(8), 1, refused.1),
            Ok(4)
        );
        let fourth = owner.pin().unwrap();
        original.read(1, &mut crossing).unwrap();
        assert_eq!(crossing, [0x10; 2 * BLOCK_BYTES]);
        fourth.read(1, &mut crossing).unwrap();
        assert_eq!(&crossing[..BLOCK_BYTES], &[0x41; BLOCK_BYTES]);
        assert_eq!(&crossing[BLOCK_BYTES..], &[0x32; BLOCK_BYTES]);

        assert_eq!(owner.reclaim_inactive(), Ok(true));
        assert_eq!(
            owner.publish_block(writer, principal(8), 3, [0x53; BLOCK_BYTES]),
            Ok(5)
        );
        let fifth = owner.pin().unwrap();
        original.read(3, &mut crossing[..BLOCK_BYTES]).unwrap();
        assert_eq!(&crossing[..BLOCK_BYTES], &[0x10; BLOCK_BYTES]);
        fifth.read(3, &mut crossing[..BLOCK_BYTES]).unwrap();
        assert_eq!(&crossing[..BLOCK_BYTES], &[0x53; BLOCK_BYTES]);
        fourth.release();
        original.release();
        assert_eq!(owner.reclaim_inactive(), Ok(true));
        fifth.read(1, &mut crossing).unwrap();
        assert_eq!(&crossing[..BLOCK_BYTES], &[0x41; BLOCK_BYTES]);
        assert_eq!(&crossing[BLOCK_BYTES..], &[0x32; BLOCK_BYTES]);
        fifth.release();
    }

    #[test]
    fn changed_block_capacity_and_session_refusal_leave_active_bytes_intact() {
        let (service, reader, writer) = admitted();
        let owner = OwnedMemoryCowBlocks::<IMAGE_BYTES, BLOCK_BYTES, 2, 2>::from_admitted(
            service,
            reader,
            principal(7),
            [0x10; IMAGE_BYTES],
        )
        .ok()
        .unwrap();
        let refused = owner
            .publish_block(writer, principal(9), 1, [0x21; BLOCK_BYTES])
            .unwrap_err();
        assert_eq!(
            refused,
            (
                OwnedMemoryCowError::Session(BlockServiceError::Denied),
                [0x21; BLOCK_BYTES]
            )
        );
        assert_eq!(
            owner.publish_block(writer, principal(8), 1, refused.1),
            Ok(2)
        );
        assert_eq!(
            owner.publish_block(writer, principal(8), 2, [0x32; BLOCK_BYTES]),
            Ok(3)
        );
        let refused = owner
            .publish_block(writer, principal(8), 3, [0x43; BLOCK_BYTES])
            .unwrap_err();
        assert_eq!(
            refused,
            (OwnedMemoryCowError::Capacity, [0x43; BLOCK_BYTES])
        );
        let active = owner.pin().unwrap();
        assert_eq!(active.generation(), 3);
        let mut crossing = [0; 2 * BLOCK_BYTES];
        active.read(1, &mut crossing).unwrap();
        assert_eq!(&crossing[..BLOCK_BYTES], &[0x21; BLOCK_BYTES]);
        assert_eq!(&crossing[BLOCK_BYTES..], &[0x32; BLOCK_BYTES]);
        owner.revoke_original_read().unwrap();
        crossing.fill(0xa5);
        assert_eq!(
            active.read(1, &mut crossing),
            Err(OwnedMemoryCowError::Session(BlockServiceError::StaleHandle))
        );
        assert_eq!(crossing, [0; 2 * BLOCK_BYTES]);
        active.release();
    }
}
