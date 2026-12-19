//! Bounded block-level COW over one owned, immutable in-process image.
//!
//! Unchanged blocks share only the original owner's immutable bytes. Changed
//! blocks occupy fixed owned slots until no retained generation references
//! them. This is not a mounted media lease or an installed read grant.

use core::cell::RefCell;
use core::convert::Infallible;
use mrml_crypto::Sha3_256;

use super::{
    BlockDeviceDescriptor, BlockRights, BlockService, BlockServiceError, BlockSessionHandle,
    OwnedMemoryCowError, StoragePrincipal, validate_transfer,
};
use crate::provider_owned_generation::MAX_PROVIDER_OWNED_BYTES;
use crate::recovery::{ExactMetadataReader, recover_reachable_from_exact_reader};
use crate::{
    ApplicationFileReadError, CheckedOpenedFileSnapshot, DIRECTORY_METADATA_BYTES, DirectoryError,
    DirectoryImage, DirectoryImageError, DirectoryMetadata, ExtentRecord, FileReadError,
    FilesystemOpenBroker, FilesystemOpenError, MAX_APPLICATION_FILE_READ, MetadataError,
    MetadataPointer, RecoveredReachableState, RecoveryError, SUPERBLOCK_BYTES,
    StorageAuthorityTable, StorageHandle, StorageName, StorageObjectId, StorageObjectKind,
    StorageAuthorityError, StorageRights, VOLUME_HEADER_BYTES, VolumeHeader,
};

const MAX_TRACKED_BLOCKS: usize = 256;
const MAX_CHANGED_BLOCKS: usize = 16;
const GENERATION_SLOTS: usize = 3;
const MAX_OFFLINE_FILE_BLOCK_BYTES: usize = 4096;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum OwnedCowOpenError {
    Geometry,
    Read(OwnedMemoryCowError),
    Header(MetadataError),
    Recovery(RecoveryError<OwnedMemoryCowError>),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum OwnedCowExtentError {
    InvalidRange,
    Read(OwnedMemoryCowError),
    WrongDigest,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum OwnedCowFileError {
    Session(OwnedMemoryCowError),
    MissingFile,
    TooLarge,
    Read(FileReadError<OwnedCowExtentError>),
}

#[derive(Debug, Eq, PartialEq)]
pub enum OwnedCowCheckedOpenError {
    Metadata(OwnedCowOpenError),
    DirectoryImage(DirectoryImageError),
    Directory(DirectoryError),
    WrongSelection,
    Broker(FilesystemOpenError),
    File(ApplicationFileReadError<OwnedCowExtentError>),
    Close(StorageAuthorityError),
}

/// Extent backend scoped to a checked in-memory read. Its private field is
/// constructed only by the COW owner and cannot be rebound by a consumer.
pub struct OwnedCowCheckedExtent<'pin> {
    read: &'pin dyn Fn(ExtentRecord, u64, &mut [u8]) -> Result<(), OwnedCowExtentError>,
}

impl OwnedCowCheckedExtent<'_> {
    /// Only Storage's sealed checked-application reader calls this method.
    /// The private closure always verifies a complete extent through one pin.
    pub(crate) fn read_scoped_extent(
        &mut self,
        record: ExtentRecord,
        offset: u64,
        output: &mut [u8],
    ) -> Result<(), OwnedCowExtentError> {
        let result = (self.read)(record, offset, output);
        if result.is_err() {
            output.fill(0);
        }
        result
    }
}

struct ScopedCowFileAuthority<'a, const A: usize> {
    authorities: &'a mut RefCell<StorageAuthorityTable<A>>,
    child: Option<StorageHandle>,
    principal: StoragePrincipal,
}

impl<const A: usize> ScopedCowFileAuthority<'_, A> {
    fn checked_close(&mut self) -> Result<(), StorageAuthorityError> {
        if let Some(child) = self.child {
            self.authorities.get_mut().revoke(child, self.principal)?;
            self.child = None;
        }
        Ok(())
    }

    fn finish_provisional<R>(&mut self, provisional: R) -> Result<R, StorageAuthorityError> {
        self.checked_close()?;
        Ok(provisional)
    }
}

impl<const A: usize> Drop for ScopedCowFileAuthority<'_, A> {
    fn drop(&mut self) {
        // The table is exclusively borrowed for this operation, and the
        // callback receives only the checked read. It cannot leave a table
        // borrow or modify the capability lineage.
        if let Some(child) = self.child {
            let _ = self.authorities.get_mut().revoke(child, self.principal);
        }
    }
}
/// An offline recovered graph and the same original pinned block generation.
/// It cannot be built from separately supplied file metadata or a fresh pin.
/// Recovery checks local consistency, not signed-member or mounted authority.
pub struct OwnedCowRecoveredImage<
    'p,
    'a,
    const N: usize,
    const BLOCK_BYTES: usize,
    const CHANGES: usize,
    const SESSIONS: usize,
    const E: usize,
    const O: usize,
> {
    pin: &'p OwnedMemoryCowBlocksRead<'a, N, BLOCK_BYTES, CHANGES, SESSIONS>,
    recovered: RecoveredReachableState<E, O>,
    header: VolumeHeader,
}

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

    /// Publishes one bounded byte range as a single generation transition.
    ///
    /// The complete range, destination generation, and all changed-block
    /// slots are checked before any owned bytes or map entry is changed.
    /// Unwritten neighbors in the first and last block retain their bytes.
    pub fn publish_range(
        &self,
        writer: BlockSessionHandle,
        writer_owner: StoragePrincipal,
        byte_offset: u64,
        input: &[u8],
    ) -> Result<u64, OwnedMemoryCowError> {
        let service = self
            .service
            .try_borrow()
            .map_err(|_| OwnedMemoryCowError::Busy)?;
        let descriptor = service
            .authorize::<Infallible>(writer, writer_owner, BlockRights::WRITE)
            .map_err(OwnedMemoryCowError::Session)?;
        if descriptor != self.descriptor {
            return Err(OwnedMemoryCowError::Session(BlockServiceError::Denied));
        }
        let offset = usize::try_from(byte_offset).map_err(|_| OwnedMemoryCowError::InvalidRange)?;
        let end = offset
            .checked_add(input.len())
            .ok_or(OwnedMemoryCowError::InvalidRange)?;
        if input.is_empty() || end > N {
            return Err(OwnedMemoryCowError::InvalidRange);
        }
        let first = offset / BLOCK_BYTES;
        let count = (end - 1) / BLOCK_BYTES - first + 1;
        if count > CHANGES {
            return Err(OwnedMemoryCowError::Capacity);
        }
        drop(service);

        let mut state = self
            .state
            .try_borrow_mut()
            .map_err(|_| OwnedMemoryCowError::Busy)?;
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
            })
            .ok_or(OwnedMemoryCowError::Capacity)?;
        let next = state
            .next
            .checked_add(1)
            .ok_or(OwnedMemoryCowError::GenerationExhausted)?;
        let active_generation = state.generations[active].ok_or(OwnedMemoryCowError::Busy)?;

        let mut allocated = [None; CHANGES];
        for ordinal in 0..count {
            let slot = (0..CHANGES).find(|&candidate| {
                !allocated[..ordinal].contains(&Some(candidate))
                    && state
                        .generations
                        .iter()
                        .enumerate()
                        .all(|(index, generation)| {
                            index == destination
                                || generation.as_ref().is_none_or(|generation| {
                                    !generation.changes.contains(&Some(candidate))
                                })
                        })
            });
            let Some(slot) = slot else {
                return Err(OwnedMemoryCowError::Capacity);
            };
            allocated[ordinal] = Some(slot);
        }

        let mut staged = [None; CHANGES];
        for (ordinal, slot) in staged.iter_mut().take(count).enumerate() {
            let block = first + ordinal;
            let block_start = block
                .checked_mul(BLOCK_BYTES)
                .ok_or(OwnedMemoryCowError::InvalidRange)?;
            let block_end = block_start
                .checked_add(BLOCK_BYTES)
                .ok_or(OwnedMemoryCowError::InvalidRange)?;
            let source = match active_generation
                .changes
                .get(block)
                .ok_or(OwnedMemoryCowError::Busy)?
            {
                Some(change) => state
                    .changed
                    .get(*change)
                    .and_then(Option::as_ref)
                    .map(<[u8; BLOCK_BYTES]>::as_slice),
                None => state.base.get(block_start..block_end),
            }
            .ok_or(OwnedMemoryCowError::Busy)?;
            let mut changed = [0; BLOCK_BYTES];
            changed.copy_from_slice(source);
            let write_start = offset.max(block_start);
            let write_end = end.min(block_end);
            let length = write_end - write_start;
            changed
                .get_mut(write_start - block_start..write_start - block_start + length)
                .ok_or(OwnedMemoryCowError::InvalidRange)?
                .copy_from_slice(
                    input
                        .get(write_start - offset..write_start - offset + length)
                        .ok_or(OwnedMemoryCowError::InvalidRange)?,
                );
            *slot = Some(changed);
        }

        let mut map = active_generation.changes;
        for ordinal in 0..count {
            let change = allocated[ordinal].expect("every changed block was preflighted");
            state.changed[change] = staged[ordinal].take();
            map[first + ordinal] = Some(change);
        }
        state.generations[destination] = Some(BlockGeneration {
            changes: map,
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

impl<'a, const N: usize, const BLOCK_BYTES: usize, const CHANGES: usize, const SESSIONS: usize>
    OwnedMemoryCowBlocksRead<'a, N, BLOCK_BYTES, CHANGES, SESSIONS>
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

    /// Recovers one offline graph using only this already-admitted, pinned
    /// generation. The returned view cannot substitute a later pin for its
    /// selected file metadata. This is not mounted or signed content custody.
    pub fn recover_image<const A: usize, const D: usize, const E: usize, const O: usize>(
        &self,
    ) -> Result<
        OwnedCowRecoveredImage<'_, 'a, N, BLOCK_BYTES, CHANGES, SESSIONS, E, O>,
        OwnedCowOpenError,
    > {
        if BLOCK_BYTES < VOLUME_HEADER_BYTES
            || BLOCK_BYTES < SUPERBLOCK_BYTES
            || BLOCK_BYTES > MAX_OFFLINE_FILE_BLOCK_BYTES
        {
            return Err(OwnedCowOpenError::Geometry);
        }
        let mut header_block = [0; MAX_OFFLINE_FILE_BLOCK_BYTES];
        self.read(0, &mut header_block[..BLOCK_BYTES])
            .map_err(OwnedCowOpenError::Read)?;
        let header = VolumeHeader::decode(&header_block[..VOLUME_HEADER_BYTES])
            .map_err(OwnedCowOpenError::Header)?;
        if usize::try_from(header.block_size()).ok() != Some(BLOCK_BYTES)
            || usize::try_from(header.block_count())
                .ok()
                .and_then(|count| count.checked_mul(BLOCK_BYTES))
                != Some(N)
        {
            return Err(OwnedCowOpenError::Geometry);
        }
        let mut primary = [0; MAX_OFFLINE_FILE_BLOCK_BYTES];
        let mut secondary = [0; MAX_OFFLINE_FILE_BLOCK_BYTES];
        self.read(header.primary_superblock(), &mut primary[..BLOCK_BYTES])
            .map_err(OwnedCowOpenError::Read)?;
        self.read(header.secondary_superblock(), &mut secondary[..BLOCK_BYTES])
            .map_err(OwnedCowOpenError::Read)?;
        let mut metadata = [0; MAX_OFFLINE_FILE_BLOCK_BYTES];
        let recovered = recover_reachable_from_exact_reader::<_, A, D, E, O>(
            header,
            &primary[..SUPERBLOCK_BYTES],
            &secondary[..SUPERBLOCK_BYTES],
            self,
            &mut metadata[..BLOCK_BYTES],
        )
        .map_err(OwnedCowOpenError::Recovery)?;
        Ok(OwnedCowRecoveredImage {
            pin: self,
            header,
            recovered,
        })
    }
}

impl<
    const N: usize,
    const BLOCK_BYTES: usize,
    const CHANGES: usize,
    const SESSIONS: usize,
    const E: usize,
    const O: usize,
> OwnedCowRecoveredImage<'_, '_, N, BLOCK_BYTES, CHANGES, SESSIONS, E, O>
{
    /// Opens a named file in the recovered root under an independent directory
    /// LOOKUP + OPEN_CHILD grant, then lends the original checked READ and exact
    /// pinned extent backend together. Neither the file state nor its origin is
    /// supplied by the caller. The provisional callback value is returned only
    /// after the exact derived grant is conclusively retired; neither the
    /// borrow nor an application loan can escape it.
    ///
    /// This supports only an admitted offline image; no mounted or installed
    /// file ownership is asserted.
    pub fn with_checked_root_file<const D: usize, const A: usize, R>(
        &self,
        authorities: &mut RefCell<StorageAuthorityTable<A>>,
        directory: StorageHandle,
        owner: StoragePrincipal,
        name: StorageName,
        consume: impl for<'read> FnOnce(
            CheckedOpenedFileSnapshot<'read, OwnedCowCheckedExtent<'read>, 1, A, E>,
        ) -> R,
    ) -> Result<R, OwnedCowCheckedOpenError> {
        let selected = self.recovered.selected().superblock();
        let mut scratch = [0; MAX_OFFLINE_FILE_BLOCK_BYTES];
        let root = self.read_root_metadata(selected.root_metadata(), &mut scratch)?;
        let metadata = DirectoryMetadata::decode(
            root.get(..DIRECTORY_METADATA_BYTES)
                .ok_or(OwnedCowCheckedOpenError::WrongSelection)?,
            self.header,
        )
        .map_err(|error| OwnedCowCheckedOpenError::Metadata(OwnedCowOpenError::Header(error)))?;
        if metadata.object() != selected.root() || metadata.parent().is_some() {
            return Err(OwnedCowCheckedOpenError::WrongSelection);
        }
        let entries = self.read_root_metadata(metadata.entries(), &mut scratch)?;
        let image = DirectoryImage::<D>::decode(
            self.header,
            metadata.object(),
            metadata.generation(),
            metadata.entries(),
            entries,
        )
        .map_err(OwnedCowCheckedOpenError::DirectoryImage)?;
        let root = image.state();
        let entry = root
            .lookup(authorities.get_mut(), directory, owner, name)
            .map_err(OwnedCowCheckedOpenError::Directory)?;
        if entry.kind() != StorageObjectKind::File {
            return Err(OwnedCowCheckedOpenError::WrongSelection);
        }
        let file = self
            .recovered
            .select_file(entry.object())
            .filter(|file| file.generation() == entry.metadata_generation())
            .ok_or(OwnedCowCheckedOpenError::WrongSelection)?;
        let (issued, child) = root
            .open_child(
                authorities.get_mut(),
                directory,
                owner,
                name,
                StorageRights::READ,
            )
            .map_err(OwnedCowCheckedOpenError::Directory)?;
        let mut scope = ScopedCowFileAuthority {
            authorities,
            child: Some(child),
            principal: owner,
        };
        if issued.object() != entry.object()
            || issued.metadata_generation() != entry.metadata_generation()
        {
            return Err(OwnedCowCheckedOpenError::WrongSelection);
        }
        let mut broker = FilesystemOpenBroker::<1>::new();
        broker
            .track_local_directory_file(
                scope.authorities.get_mut(),
                root,
                directory,
                owner,
                name,
                child,
            )
            .map_err(OwnedCowCheckedOpenError::Broker)?;
        let read = |record: ExtentRecord, offset: u64, output: &mut [u8]| {
            self.read_verified_extent(record, offset, output)
        };
        let mut backend = OwnedCowCheckedExtent { read: &read };
        let live = || self.pin.owner.check_original_read().is_ok();
        let checked = broker
            .checked_owned_snapshot(
                &*scope.authorities,
                child,
                owner,
                file.file_state(),
                &mut backend,
            )
            .and_then(|checked| checked.require_scoped_liveness(&live))
            .map_err(OwnedCowCheckedOpenError::File)?;
        let provisional = consume(checked);
        scope
            .finish_provisional(provisional)
            .map_err(OwnedCowCheckedOpenError::Close)
    }

    fn read_root_metadata<'s>(
        &self,
        pointer: MetadataPointer,
        scratch: &'s mut [u8; MAX_OFFLINE_FILE_BLOCK_BYTES],
    ) -> Result<&'s [u8], OwnedCowCheckedOpenError> {
        let length = (pointer.blocks() as usize)
            .checked_mul(BLOCK_BYTES)
            .filter(|length| *length <= scratch.len())
            .ok_or(OwnedCowCheckedOpenError::Metadata(
                OwnedCowOpenError::Geometry,
            ))?;
        self.pin
            .read(pointer.block(), &mut scratch[..length])
            .map_err(|error| OwnedCowCheckedOpenError::Metadata(OwnedCowOpenError::Read(error)))?;
        Ok(&scratch[..length])
    }
    /// Copies from the exact selected file while the original generation pin
    /// remains borrowed. No output survives a digest, range, or session error.
    pub fn copy_file(
        &self,
        object: StorageObjectId,
        offset: u64,
        output: &mut [u8],
    ) -> Result<usize, OwnedCowFileError> {
        output.fill(0);
        self.pin
            .owner
            .check_original_read()
            .map_err(OwnedCowFileError::Session)?;
        if output.len() > MAX_APPLICATION_FILE_READ {
            return Err(OwnedCowFileError::TooLarge);
        }
        let selected = self
            .recovered
            .select_file(object)
            .ok_or(OwnedCowFileError::MissingFile)?;
        let result = selected.file_state().read_verified_ranges(
            offset,
            output,
            |record, extent_offset, destination| {
                self.read_verified_extent(record, extent_offset, destination)
            },
        );
        if result.is_err() {
            output.fill(0);
        }
        result.map_err(OwnedCowFileError::Read)
    }

    fn read_verified_extent(
        &self,
        record: ExtentRecord,
        offset: u64,
        output: &mut [u8],
    ) -> Result<(), OwnedCowExtentError> {
        let first = record
            .physical_block()
            .ok_or(OwnedCowExtentError::InvalidRange)?;
        let count =
            usize::try_from(record.block_count()).map_err(|_| OwnedCowExtentError::InvalidRange)?;
        let total = count
            .checked_mul(BLOCK_BYTES)
            .ok_or(OwnedCowExtentError::InvalidRange)?;
        let start = usize::try_from(offset).map_err(|_| OwnedCowExtentError::InvalidRange)?;
        if start
            .checked_add(output.len())
            .filter(|end| *end <= total)
            .is_none()
        {
            return Err(OwnedCowExtentError::InvalidRange);
        }
        let mut block = [0; MAX_OFFLINE_FILE_BLOCK_BYTES];
        let mut digest = Sha3_256::new();
        for index in 0..count {
            let physical = first
                .checked_add(u64::try_from(index).map_err(|_| OwnedCowExtentError::InvalidRange)?)
                .ok_or(OwnedCowExtentError::InvalidRange)?;
            self.pin
                .read(physical, &mut block[..BLOCK_BYTES])
                .map_err(OwnedCowExtentError::Read)?;
            digest.update(&block[..BLOCK_BYTES]);
        }
        if digest.finalize() != record.content_digest() {
            return Err(OwnedCowExtentError::WrongDigest);
        }
        let mut written = 0;
        while written < output.len() {
            let position = start + written;
            let index = position / BLOCK_BYTES;
            let inside = position % BLOCK_BYTES;
            let physical = first
                .checked_add(u64::try_from(index).map_err(|_| OwnedCowExtentError::InvalidRange)?)
                .ok_or(OwnedCowExtentError::InvalidRange)?;
            self.pin
                .read(physical, &mut block[..BLOCK_BYTES])
                .map_err(OwnedCowExtentError::Read)?;
            let count = (BLOCK_BYTES - inside).min(output.len() - written);
            output[written..written + count].copy_from_slice(&block[inside..inside + count]);
            written += count;
        }
        Ok(())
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
    fn provisional_value_requires_its_own_checked_child_close() {
        let (service, reader, _) = admitted();
        let backing = OwnedMemoryCowBlocks::<IMAGE_BYTES, BLOCK_BYTES, 3, 2>::from_admitted(
            service, reader, principal(7), [0x10; IMAGE_BYTES],
        )
        .ok()
        .unwrap();
        let pin = backing.pin().unwrap();
        let generation = pin.generation();
        let volume = crate::VolumeId::new([7; 16]).unwrap();
        let root = StorageObjectId::new(volume, 1).unwrap();
        let file = StorageObjectId::new(volume, 2).unwrap();
        let mut table = RefCell::new(StorageAuthorityTable::<3>::new());
        let parent = table.get_mut().insert(
            root, StorageObjectKind::Directory,
            StorageRights::LOOKUP.union(StorageRights::OPEN_CHILD), principal(7),
        ).unwrap();
        let child = table.get_mut().insert_child_derived(
            parent, principal(7), StorageRights::OPEN_CHILD,
            file, StorageObjectKind::File, StorageRights::READ,
        ).unwrap();
        let mut scope = ScopedCowFileAuthority {
            authorities: &mut table, child: Some(child), principal: principal(7),
        };
        assert_eq!(scope.finish_provisional(generation), Ok(generation));
        drop(scope);
        assert!(table.get_mut().authorize(
            child, principal(7), StorageObjectKind::File, StorageRights::READ,
        ).is_err());

        let child = table.get_mut().insert_child_derived(
            parent, principal(7), StorageRights::OPEN_CHILD,
            file, StorageObjectKind::File, StorageRights::READ,
        ).unwrap();
        let mut foreign = ScopedCowFileAuthority {
            authorities: &mut table, child: Some(child), principal: principal(8),
        };
        assert_eq!(foreign.finish_provisional(generation), Err(StorageAuthorityError::InvalidHandle));
        drop(foreign);
        assert!(table.get_mut().authorize(
            child, principal(7), StorageObjectKind::File, StorageRights::READ,
        ).is_ok());
        table.get_mut().revoke(child, principal(7)).unwrap();
        assert_eq!(pin.generation(), generation);
        pin.release();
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

    #[test]
    fn byte_range_publication_preserves_neighbors_and_crossing_pins() {
        let (service, reader, writer) = admitted();
        let owner = OwnedMemoryCowBlocks::<IMAGE_BYTES, BLOCK_BYTES, 5, 2>::from_admitted(
            service,
            reader,
            principal(7),
            [0x10; IMAGE_BYTES],
        )
        .ok()
        .unwrap();
        let original = owner.pin().unwrap();
        assert_eq!(
            owner.publish_range(writer, principal(8), (BLOCK_BYTES - 3) as u64, &[0x21; 7]),
            Ok(2)
        );
        let intermediate = owner.pin().unwrap();
        assert_eq!(
            owner.publish_range(
                writer,
                principal(8),
                (3 * BLOCK_BYTES + 4) as u64,
                &[0x32; 2]
            ),
            Ok(3)
        );
        let current = owner.pin().unwrap();

        let mut crossing = [0; 2 * BLOCK_BYTES];
        original.read(0, &mut crossing).unwrap();
        assert_eq!(crossing, [0x10; 2 * BLOCK_BYTES]);
        intermediate.read(0, &mut crossing).unwrap();
        assert_eq!(&crossing[..BLOCK_BYTES - 3], &[0x10; BLOCK_BYTES - 3]);
        assert_eq!(&crossing[BLOCK_BYTES - 3..BLOCK_BYTES + 4], &[0x21; 7]);
        assert_eq!(&crossing[BLOCK_BYTES + 4..], &[0x10; BLOCK_BYTES - 4]);
        current.read(0, &mut crossing).unwrap();
        assert_eq!(&crossing[BLOCK_BYTES - 3..BLOCK_BYTES + 4], &[0x21; 7]);
        current.read(3, &mut crossing[..BLOCK_BYTES]).unwrap();
        assert_eq!(&crossing[..4], &[0x10; 4]);
        assert_eq!(&crossing[4..6], &[0x32; 2]);
        assert_eq!(&crossing[6..BLOCK_BYTES], &[0x10; BLOCK_BYTES - 6]);

        let retry = [0x43; 8];
        assert_eq!(
            owner.publish_range(writer, principal(8), (BLOCK_BYTES - 2) as u64, &retry),
            Err(OwnedMemoryCowError::Capacity)
        );
        current.read(0, &mut crossing).unwrap();
        assert_eq!(&crossing[BLOCK_BYTES - 3..BLOCK_BYTES + 4], &[0x21; 7]);
        current.release();
        intermediate.release();
        assert_eq!(
            owner.publish_range(writer, principal(8), (BLOCK_BYTES - 2) as u64, &retry),
            Ok(4)
        );
        let latest = owner.pin().unwrap();
        original.read(0, &mut crossing).unwrap();
        assert_eq!(crossing, [0x10; 2 * BLOCK_BYTES]);
        latest.read(0, &mut crossing).unwrap();
        assert_eq!(crossing[BLOCK_BYTES - 3], 0x21);
        assert_eq!(&crossing[BLOCK_BYTES - 2..BLOCK_BYTES + 6], &retry);
        assert_eq!(crossing[BLOCK_BYTES + 6], 0x10);
        assert_eq!(owner.reclaim_inactive(), Ok(true));
        original.read(0, &mut crossing).unwrap();
        assert_eq!(crossing, [0x10; 2 * BLOCK_BYTES]);
        latest.read(0, &mut crossing).unwrap();
        assert_eq!(&crossing[BLOCK_BYTES - 2..BLOCK_BYTES + 6], &retry);
        original.release();
        assert_eq!(owner.reclaim_inactive(), Ok(true));
        latest.release();
    }

    #[test]
    fn byte_range_refuses_stale_session_and_insufficient_overlay_atomically() {
        let (service, reader, writer) = admitted();
        let owner = OwnedMemoryCowBlocks::<IMAGE_BYTES, BLOCK_BYTES, 3, 2>::from_admitted(
            service,
            reader,
            principal(7),
            [0x10; IMAGE_BYTES],
        )
        .ok()
        .unwrap();
        let stale = BlockSessionHandle::from_token(writer.token() + (1_u64 << 32)).unwrap();
        let missing = BlockSessionHandle::from_token((1_u64 << 32) | 99).unwrap();
        assert_eq!(
            owner.publish_range(missing, principal(8), (BLOCK_BYTES - 2) as u64, &[0x21; 4]),
            Err(OwnedMemoryCowError::Session(BlockServiceError::StaleHandle))
        );
        assert_eq!(
            owner.publish_range(stale, principal(8), (BLOCK_BYTES - 2) as u64, &[0x21; 4]),
            Err(OwnedMemoryCowError::Session(BlockServiceError::StaleHandle))
        );
        assert_eq!(
            owner.publish_range(writer, principal(9), (BLOCK_BYTES - 2) as u64, &[0x21; 4]),
            Err(OwnedMemoryCowError::Session(BlockServiceError::Denied))
        );
        assert_eq!(
            owner.publish_range(writer, principal(8), (BLOCK_BYTES - 2) as u64, &[0x21; 4]),
            Ok(2)
        );
        assert_eq!(
            owner.publish_range(writer, principal(8), (2 * BLOCK_BYTES + 1) as u64, &[0x32]),
            Ok(3)
        );
        let active = owner.pin().unwrap();
        let mut crossing = [0; 2 * BLOCK_BYTES];
        active.read(0, &mut crossing).unwrap();
        assert_eq!(&crossing[BLOCK_BYTES - 2..BLOCK_BYTES + 2], &[0x21; 4]);
        assert_eq!(
            owner.publish_range(writer, principal(8), (BLOCK_BYTES - 3) as u64, &[0x43; 6]),
            Err(OwnedMemoryCowError::Capacity)
        );
        assert_eq!(
            owner.publish_range(writer, principal(8), (IMAGE_BYTES - 2) as u64, &[0x44; 4]),
            Err(OwnedMemoryCowError::InvalidRange)
        );
        active.read(0, &mut crossing).unwrap();
        assert_eq!(
            &crossing[BLOCK_BYTES - 3..BLOCK_BYTES + 3],
            &[0x10, 0x21, 0x21, 0x21, 0x21, 0x10]
        );
        assert_eq!(active.generation(), 3);
        active.release();
    }
}
