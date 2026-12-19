//! Safe hosted reference for an exclusive, provider-owned read generation.
//!
//! This is deliberately test-only. Native BlockServiceBackend and the block
//! protocol cannot issue an immutable-generation lease. The owned bytes here
//! are fixture backing, not a mounted file, device pin, or launch grant.

use super::{
    BlockDeviceDescriptor, BlockRights, BlockService, BlockServiceError, BlockSessionHandle,
    StoragePrincipal, validate_transfer,
};
use crate::MAX_BLOCK_TRANSFER_BYTES;
use crate::MetadataPointer;
use crate::recovery::ExactMetadataReader;
use core::{cell::RefCell, convert::Infallible};

#[derive(Debug, Eq, PartialEq)]
enum PinError {
    Session(BlockServiceError<Infallible>),
    WrongDevice,
    Unsupported,
    Busy,
    InvalidRange,
    WrongDigest,
    GenerationExhausted,
}

enum Backing<const N: usize> {
    Owned([u8; N]),
    Unsupported,
}

struct State<const N: usize> {
    backing: Backing<N>,
    generation: u64,
    pinned: bool,
}

/// The descriptor and fixed-capacity bytes originate together in this hosted
/// provider. Callers cannot supply a separate generation when acquiring a pin.
struct HostedProvider<const N: usize> {
    descriptor: BlockDeviceDescriptor,
    state: RefCell<State<N>>,
}

#[must_use = "the original provider retains a pin until release is confirmed"]
struct HostedPin<'a, const N: usize, const DEVICES: usize, const SESSIONS: usize> {
    provider: &'a HostedProvider<N>,
    service: &'a BlockService<DEVICES, SESSIONS>,
    session: BlockSessionHandle,
    owner: StoragePrincipal,
    generation: u64,
}

impl<const N: usize> HostedProvider<N> {
    fn owned(descriptor: BlockDeviceDescriptor, bytes: [u8; N]) -> Option<Self> {
        let block_bytes = usize::try_from(descriptor.block_size()).ok()?;
        if N == 0
            || N > MAX_BLOCK_TRANSFER_BYTES
            || !N.is_multiple_of(block_bytes)
            || N / block_bytes != usize::try_from(descriptor.block_count()).ok()?
        {
            return None;
        }
        Some(Self {
            descriptor,
            state: RefCell::new(State {
                backing: Backing::Owned(bytes),
                generation: 1,
                pinned: false,
            }),
        })
    }

    fn unsupported(descriptor: BlockDeviceDescriptor) -> Self {
        Self {
            descriptor,
            state: RefCell::new(State {
                backing: Backing::Unsupported,
                generation: 1,
                pinned: false,
            }),
        }
    }

    fn descriptor(&self) -> BlockDeviceDescriptor {
        self.descriptor
    }

    fn issue<'a, const DEVICES: usize, const SESSIONS: usize>(
        &'a self,
        service: &'a BlockService<DEVICES, SESSIONS>,
        session: BlockSessionHandle,
        owner: StoragePrincipal,
    ) -> Result<HostedPin<'a, N, DEVICES, SESSIONS>, PinError> {
        let descriptor = service
            .authorized_read_descriptor(session, owner)
            .map_err(PinError::Session)?;
        if descriptor != self.descriptor {
            return Err(PinError::WrongDevice);
        }
        let mut state = self.state.try_borrow_mut().map_err(|_| PinError::Busy)?;
        if matches!(state.backing, Backing::Unsupported) {
            return Err(PinError::Unsupported);
        }
        if state.pinned {
            return Err(PinError::Busy);
        }
        state.pinned = true;
        let generation = state.generation;
        drop(state);
        Ok(HostedPin {
            provider: self,
            service,
            session,
            owner,
            generation,
        })
    }

    /// The ordinary hosted write transition is refused for the entire pin.
    /// A replacement becomes visible only after explicit release.
    fn publish<const DEVICES: usize, const SESSIONS: usize>(
        &self,
        service: &BlockService<DEVICES, SESSIONS>,
        session: BlockSessionHandle,
        owner: StoragePrincipal,
        replacement: [u8; N],
    ) -> Result<u64, PinError> {
        let descriptor = service
            .authorize::<Infallible>(session, owner, BlockRights::WRITE)
            .map_err(PinError::Session)?;
        if descriptor != self.descriptor {
            return Err(PinError::WrongDevice);
        }
        let mut state = self.state.try_borrow_mut().map_err(|_| PinError::Busy)?;
        if state.pinned {
            return Err(PinError::Busy);
        }
        let next = state
            .generation
            .checked_add(1)
            .ok_or(PinError::GenerationExhausted)?;
        if matches!(state.backing, Backing::Unsupported) {
            return Err(PinError::Unsupported);
        }
        state.backing = Backing::Owned(replacement);
        state.generation = next;
        Ok(next)
    }
}

impl<const N: usize, const DEVICES: usize, const SESSIONS: usize>
    HostedPin<'_, N, DEVICES, SESSIONS>
{
    fn read(&self, block: u64, output: &mut [u8]) -> Result<(), PinError> {
        output.fill(0);
        let descriptor = self
            .service
            .authorized_read_descriptor(self.session, self.owner)
            .map_err(PinError::Session)?;
        if descriptor != self.provider.descriptor {
            return Err(PinError::WrongDevice);
        }
        validate_transfer::<Infallible>(descriptor, block, output.len())
            .map_err(|_| PinError::InvalidRange)?;
        let state = self
            .provider
            .state
            .try_borrow()
            .map_err(|_| PinError::Busy)?;
        if !state.pinned || state.generation != self.generation {
            return Err(PinError::Busy);
        }
        let Backing::Owned(bytes) = &state.backing else {
            return Err(PinError::Unsupported);
        };
        let block_bytes =
            usize::try_from(descriptor.block_size()).map_err(|_| PinError::InvalidRange)?;
        let start = usize::try_from(block)
            .ok()
            .and_then(|value| value.checked_mul(block_bytes))
            .ok_or(PinError::InvalidRange)?;
        let source = bytes
            .get(
                start
                    ..start
                        .checked_add(output.len())
                        .ok_or(PinError::InvalidRange)?,
            )
            .ok_or(PinError::InvalidRange)?;
        output.copy_from_slice(source);
        Ok(())
    }

    /// An unconfirmed or abandoned pin leaves the provider busy, not reusable.
    fn release(self) -> Result<(), Self> {
        let Ok(mut state) = self.provider.state.try_borrow_mut() else {
            return Err(self);
        };
        if !state.pinned || state.generation != self.generation {
            drop(state);
            return Err(self);
        }
        state.pinned = false;
        Ok(())
    }
}

/// Recovery reads metadata through the same pin that will later serve file
/// extents. The recovered graph is an observation, not a mounted READ grant.
impl<const N: usize, const DEVICES: usize, const SESSIONS: usize> ExactMetadataReader
    for &HostedPin<'_, N, DEVICES, SESSIONS>
{
    type Error = PinError;

    fn read_exact_metadata(
        &mut self,
        pointer: MetadataPointer,
        output: &mut [u8],
    ) -> Result<(), Self::Error> {
        let block_bytes = usize::try_from(self.provider.descriptor.block_size())
            .map_err(|_| PinError::InvalidRange)?;
        if usize::try_from(pointer.blocks())
            .ok()
            .and_then(|count| count.checked_mul(block_bytes))
            != Some(output.len())
        {
            output.fill(0);
            return Err(PinError::InvalidRange);
        }
        self.read(pointer.block(), output)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::recovery::recover_reachable_from_exact_reader;
    use crate::{
        AllocationImage, AllocationKind, AllocationRecord, BlockDeviceId, DIRECTORY_METADATA_BYTES,
        DirectoryEntry, DirectoryImage, DirectoryMetadata, ExtentImage, ExtentRecord,
        FILE_METADATA_BYTES, FileMetadata, ObjectIdAllocatorImage, OwnedMemoryCowBlock,
        OwnedMemoryCowBlocks, OwnedMemoryCowError, SUPERBLOCK_BYTES,
        StorageName, StorageObjectId, StorageObjectKind,
        StoragePrincipal, Superblock, VOLUME_HEADER_BYTES, VolumeHeader, VolumeId,
    };
    use mrml_crypto::Sha3_256;

    const BLOCK_BYTES: usize = 4096;
    const IMAGE_BYTES: usize = BLOCK_BYTES * 2;

    fn owner(value: u64) -> StoragePrincipal {
        StoragePrincipal::new(value).unwrap()
    }

    fn provider(bytes: [u8; IMAGE_BYTES]) -> HostedProvider<IMAGE_BYTES> {
        let descriptor =
            BlockDeviceDescriptor::new(BlockDeviceId::new(17).unwrap(), BLOCK_BYTES as u32, 2)
                .unwrap();
        HostedProvider::owned(descriptor, bytes).unwrap()
    }

    /// Two inert files in one recovered root, with independently checked data
    /// extents. The same admitted COW pin will serve both checked opens.
    fn two_file_image() -> [u8; 13 * BLOCK_BYTES] {
        let volume = VolumeId::new([7; 16]).unwrap();
        let header = VolumeHeader::new(volume, BLOCK_BYTES as u32, 13, 1, 2).unwrap();
        let root = StorageObjectId::new(volume, 1).unwrap();
        let alpha = StorageObjectId::new(volume, 7).unwrap();
        let beta = StorageObjectId::new(volume, 8).unwrap();
        let pointer = |block| MetadataPointer::new(block, 1).unwrap();
        let mut image = [0; 13 * BLOCK_BYTES];
        let mut blocks = image.chunks_exact_mut(BLOCK_BYTES);
        header.encode(
            blocks.next().unwrap()[..VOLUME_HEADER_BYTES]
                .as_mut()
                .try_into()
                .unwrap(),
        );
        let superblock = Superblock::new(header, 5, 4, root, pointer(3), pointer(7)).unwrap();
        for block in blocks.by_ref().take(2) {
            superblock.encode(block[..SUPERBLOCK_BYTES].as_mut().try_into().unwrap());
        }
        DirectoryMetadata::new(header, root, 2, None, 2, pointer(4))
            .unwrap()
            .encode(
                blocks.next().unwrap()[..DIRECTORY_METADATA_BYTES]
                    .as_mut()
                    .try_into()
                    .unwrap(),
            );
        let entries = [("alpha", alpha), ("beta", beta)].map(|(name, object)| {
            DirectoryEntry::new(
                StorageName::new(name).unwrap(),
                object,
                StorageObjectKind::File,
                3,
            )
            .unwrap()
        });
        DirectoryImage::<2>::build(header, root, 2, pointer(4), &entries)
            .unwrap()
            .encode(blocks.next().unwrap())
            .unwrap();
        for (object, length, extent_metadata, data_block, byte) in
            [(alpha, 7, 6, 9, b'A'), (beta, 9, 11, 12, b'B')]
        {
            let metadata_block = blocks.next().unwrap();
            FileMetadata::new(
                header,
                object,
                3,
                length,
                1,
                pointer(extent_metadata),
                Sha3_256::digest(&[byte; 9][..length as usize]),
            )
            .unwrap()
            .encode(metadata_block[..FILE_METADATA_BYTES].as_mut().try_into().unwrap());
            let extent_block_bytes = blocks.next().unwrap();
            let extent = ExtentRecord::data(
                object,
                3,
                0,
                1,
                data_block,
                Sha3_256::digest(&[byte; BLOCK_BYTES]),
            )
            .unwrap();
            ExtentImage::<1>::build(
                header,
                object,
                3,
                length,
                pointer(extent_metadata),
                &[extent],
            )
            .unwrap()
            .encode(extent_block_bytes)
            .unwrap();
            if object == alpha {
                let records = [
                    (root, 2, 3, AllocationKind::ObjectMetadata),
                    (root, 2, 4, AllocationKind::DirectoryEntries),
                    (alpha, 3, 5, AllocationKind::ObjectMetadata),
                    (alpha, 3, 6, AllocationKind::FileExtents),
                    (root, 5, 7, AllocationKind::AllocationMetadata),
                    (root, 5, 8, AllocationKind::ObjectIdAllocatorMetadata),
                    (alpha, 3, 9, AllocationKind::FileData),
                    (beta, 3, 10, AllocationKind::ObjectMetadata),
                    (beta, 3, 11, AllocationKind::FileExtents),
                    (beta, 3, 12, AllocationKind::FileData),
                ]
                .map(|(id, generation, block, kind)| {
                    AllocationRecord::new(id, generation, block, 1, kind).unwrap()
                });
                AllocationImage::<10>::build(header, 5, pointer(7), &records)
                    .unwrap()
                    .encode(blocks.next().unwrap())
                    .unwrap();
                ObjectIdAllocatorImage::build(header, 5, Some(9), pointer(8))
                    .unwrap()
                    .encode(blocks.next().unwrap())
                    .unwrap();
            }
            blocks.next().unwrap().fill(byte);
        }
        image
    }

    #[test]
    fn one_owned_generation_serves_two_checked_members_and_releases_them() {
        use crate::{StorageAuthorityTable, StorageRights};
        use core::cell::RefCell;

        const N: usize = 13 * BLOCK_BYTES;
        let descriptor =
            BlockDeviceDescriptor::new(BlockDeviceId::new(43).unwrap(), BLOCK_BYTES as u32, 13)
                .unwrap();
        let mut service = BlockService::<1, 2>::new();
        service.register_device(descriptor).unwrap();
        let reader = service
            .grant(descriptor.id(), owner(7), BlockRights::READ)
            .unwrap();
        let writer = service
            .grant(descriptor.id(), owner(8), BlockRights::WRITE)
            .unwrap();
        let backing = OwnedMemoryCowBlocks::<N, BLOCK_BYTES, 2, 2>::from_admitted(
            service,
            reader,
            owner(7),
            two_file_image(),
        )
        .ok()
        .unwrap();
        let pin = backing.pin().unwrap();
        let generation = pin.generation();
        let recovered = pin.recover_image::<32, 16, 16, 16>().unwrap();
        let mut table = RefCell::new(StorageAuthorityTable::<3>::new());
        let root = StorageObjectId::new(VolumeId::new([7; 16]).unwrap(), 1).unwrap();
        let directory = table
            .get_mut()
            .insert(
                root,
                StorageObjectKind::Directory,
                StorageRights::LOOKUP.union(StorageRights::OPEN_CHILD),
                owner(7),
            )
            .unwrap();
        let mut retired = [None; 2];
        for (index, name, expected) in [(0, "alpha", b'A'), (1, "beta", b'B')] {
            retired[index] = Some(
                recovered
                    .with_checked_root_file::<2, _, _>(
                        &mut table,
                        directory,
                        owner(7),
                        StorageName::new(name).unwrap(),
                        |mut file| {
                            let version = file.version().unwrap();
                            assert_eq!(version.generation(), 3);
                            let snapshot = file.collect_owned::<9>().unwrap();
                            assert_eq!(
                                snapshot.bytes(),
                                &[expected; 9][..if index == 0 { 7 } else { 9 }]
                            );
                            snapshot.opened()
                        },
                    )
                    .unwrap(),
            );
            assert_eq!(pin.generation(), generation);
        }
        assert_ne!(retired[0], retired[1]);
        for child in retired.into_iter().flatten() {
            assert!(
                table
                    .get_mut()
                    .authorize(
                        child,
                        owner(7),
                        StorageObjectKind::File,
                        StorageRights::READ
                    )
                    .is_err()
            );
        }

        // Publishing a different version cannot change either already pinned
        // member. The successor's changed bytes fail its old file digest.
        assert_eq!(
            backing.publish_range(writer, owner(8), (12 * BLOCK_BYTES) as u64, b"C"),
            Ok(2),
        );
        let original: [u8; 9] = recovered
            .with_checked_root_file::<2, _, _>(
                &mut table,
                directory,
                owner(7),
                StorageName::new("beta").unwrap(),
                |mut file| {
                    file.collect_owned::<9>()
                        .unwrap()
                        .bytes()
                        .try_into()
                        .unwrap()
                },
            )
            .unwrap();
        assert_eq!(original, [b'B'; 9]);
        let successor = backing.pin().unwrap();
        assert_ne!(successor.generation(), generation);
        let next = successor.recover_image::<32, 16, 16, 16>().unwrap();
        assert!(
            next.with_checked_root_file::<2, _, _>(
                &mut table,
                directory,
                owner(7),
                StorageName::new("beta").unwrap(),
                |mut file| file.collect_owned::<9>().map(|_| ()),
            )
            .unwrap()
            .is_err()
        );
        drop(next);
        drop(recovered);
        assert_eq!(backing.reclaim_inactive(), Ok(false));
        pin.release();
        assert_eq!(backing.reclaim_inactive(), Ok(true));
        successor.release();
    }

    /// Valid hosted filesystem bytes. Digests describe this inert fixture;
    /// they do not authenticate an installed image or signed package member.
    fn recovered_file_image() -> [u8; 11 * BLOCK_BYTES] {
        let volume = VolumeId::new([7; 16]).unwrap();
        let header = VolumeHeader::new(volume, BLOCK_BYTES as u32, 11, 1, 2).unwrap();
        let root = StorageObjectId::new(volume, 1).unwrap();
        let file = StorageObjectId::new(volume, 7).unwrap();
        let pointer = |block| MetadataPointer::new(block, 1).unwrap();
        let mut image = [0; 11 * BLOCK_BYTES];
        let mut blocks = image.chunks_exact_mut(BLOCK_BYTES);
        header.encode(
            blocks.next().unwrap()[..VOLUME_HEADER_BYTES]
                .as_mut()
                .try_into()
                .unwrap(),
        );
        let superblock = Superblock::new(header, 5, 4, root, pointer(3), pointer(7)).unwrap();
        for slot in blocks.by_ref().take(2) {
            superblock.encode(slot[..SUPERBLOCK_BYTES].as_mut().try_into().unwrap());
        }
        DirectoryMetadata::new(header, root, 2, None, 1, pointer(4))
            .unwrap()
            .encode(
                blocks.next().unwrap()[..DIRECTORY_METADATA_BYTES]
                    .as_mut()
                    .try_into()
                    .unwrap(),
            );
        let entry = DirectoryEntry::new(
            StorageName::new("sparse").unwrap(),
            file,
            StorageObjectKind::File,
            3,
        )
        .unwrap();
        DirectoryImage::<1>::build(header, root, 2, pointer(4), &[entry])
            .unwrap()
            .encode(blocks.next().unwrap())
            .unwrap();
        let mut logical = Sha3_256::new();
        logical.update(&[b'A'; BLOCK_BYTES]);
        logical.update(&[0; BLOCK_BYTES]);
        logical.update(&[b'B'; 5]);
        let extents = [
            ExtentRecord::data(file, 3, 0, 1, 9, Sha3_256::digest(&[b'A'; BLOCK_BYTES])).unwrap(),
            ExtentRecord::hole(file, 3, 1, 1).unwrap(),
            ExtentRecord::data(file, 3, 2, 1, 10, Sha3_256::digest(&[b'B'; BLOCK_BYTES])).unwrap(),
        ];
        FileMetadata::new(
            header,
            file,
            3,
            2 * BLOCK_BYTES as u64 + 5,
            3,
            pointer(6),
            logical.finalize(),
        )
        .unwrap()
        .encode(
            blocks.next().unwrap()[..FILE_METADATA_BYTES]
                .as_mut()
                .try_into()
                .unwrap(),
        );
        ExtentImage::<3>::build(
            header,
            file,
            3,
            2 * BLOCK_BYTES as u64 + 5,
            pointer(6),
            &extents,
        )
        .unwrap()
        .encode(blocks.next().unwrap())
        .unwrap();
        let records = [
            (root, 2, 3, AllocationKind::ObjectMetadata),
            (root, 2, 4, AllocationKind::DirectoryEntries),
            (file, 3, 5, AllocationKind::ObjectMetadata),
            (file, 3, 6, AllocationKind::FileExtents),
            (root, 5, 7, AllocationKind::AllocationMetadata),
            (root, 5, 8, AllocationKind::ObjectIdAllocatorMetadata),
            (file, 3, 9, AllocationKind::FileData),
            (file, 3, 10, AllocationKind::FileData),
        ]
        .map(|(id, generation, block, kind)| {
            AllocationRecord::new(id, generation, block, 1, kind).unwrap()
        });
        AllocationImage::<8>::build(header, 5, pointer(7), &records)
            .unwrap()
            .encode(blocks.next().unwrap())
            .unwrap();
        ObjectIdAllocatorImage::build(header, 5, Some(8), pointer(8))
            .unwrap()
            .encode(blocks.next().unwrap())
            .unwrap();
        blocks.next().unwrap().fill(b'A');
        blocks.next().unwrap().fill(b'B');
        image
    }

    #[test]
    fn pinned_diagnostic_directory_capture_survives_successor_rename() {
        use crate::{GigaFsImageReader, GigaFsReadAt, OwnedMemoryCowBlocksRead};

        const N: usize = 11 * BLOCK_BYTES;
        struct Source<'p, 'a>(&'p OwnedMemoryCowBlocksRead<'a, N, BLOCK_BYTES, 2, 2>);
        impl GigaFsReadAt for Source<'_, '_> {
            type Error = OwnedMemoryCowError;

            fn read_at(&mut self, offset: u64, output: &mut [u8]) -> Result<usize, Self::Error> {
                let mut bytes = [0; BLOCK_BYTES];
                let within = offset as usize % BLOCK_BYTES;
                let count = output.len().min(BLOCK_BYTES - within);
                self.0.read(offset / BLOCK_BYTES as u64, &mut bytes)?;
                output[..count].copy_from_slice(&bytes[within..within + count]);
                Ok(count)
            }
        }

        let volume = VolumeId::new([7; 16]).unwrap();
        let root = StorageObjectId::new(volume, 1).unwrap();
        let header = VolumeHeader::new(volume, BLOCK_BYTES as u32, 11, 1, 2).unwrap();
        let entries_pointer = MetadataPointer::new(4, 1).unwrap();
        let encode = |generation, first, out: &mut [u8]| {
            let (metadata, entries) = out.split_at_mut(BLOCK_BYTES);
            DirectoryMetadata::new(header, root, generation, None, 2, entries_pointer)
                .unwrap()
                .encode((&mut metadata[..DIRECTORY_METADATA_BYTES]).try_into().unwrap());
            let rows = [(first, 7), ("zeta", 8)].map(|(name, local)| {
                DirectoryEntry::new(
                    StorageName::new(name).unwrap(),
                    StorageObjectId::new(volume, local).unwrap(),
                    StorageObjectKind::File,
                    3,
                ).unwrap()
            });
            DirectoryImage::<2>::build(header, root, generation, entries_pointer, &rows)
                .unwrap().encode(entries).unwrap();
        };

        // These bytes are diagnostic fixtures. Neither view performs a
        // filesystem mount or validates the complete recovered object graph.
        let mut initial = recovered_file_image();
        encode(2, "alpha", &mut initial[3 * BLOCK_BYTES..5 * BLOCK_BYTES]);
        let descriptor =
            BlockDeviceDescriptor::new(BlockDeviceId::new(41).unwrap(), BLOCK_BYTES as u32, 11)
                .unwrap();
        let mut service = BlockService::<1, 2>::new();
        service.register_device(descriptor).unwrap();
        let reader = service.grant(descriptor.id(), owner(7), BlockRights::READ).unwrap();
        let writer = service.grant(descriptor.id(), owner(8), BlockRights::WRITE).unwrap();
        let backing = OwnedMemoryCowBlocks::<N, BLOCK_BYTES, 2, 2>::from_admitted(
            service, reader, owner(7), initial,
        ).ok().unwrap();
        let first = backing.pin().unwrap();
        let capture = |pin| {
            let mut source = Source(pin);
            let mut reader = GigaFsImageReader::new(&mut source, N as u64).unwrap();
            let image = reader.inspect_root_entries::<2>(false, &mut [0; BLOCK_BYTES]).unwrap();
            [0, 1].map(|i| {
                let entry = image.state().entry(i).unwrap();
                (entry.name(), entry.object())
            })
        };
        let original = capture(&first);
        let mut pages = original.chunks_exact(1);
        assert_eq!(pages.next().unwrap()[0].0.as_str(), "alpha");

        let mut successor = [0; 2 * BLOCK_BYTES];
        encode(3, "bravo", &mut successor);
        assert_eq!(
            backing.publish_range(writer, owner(8), (3 * BLOCK_BYTES) as u64, &successor),
            Ok(2),
        );
        assert_eq!(pages.next().unwrap()[0].0.as_str(), "zeta");
        assert_eq!(pages.next(), None);
        assert_eq!(capture(&first), original);
        let next = backing.pin().unwrap();
        let current = capture(&next);
        assert_eq!(current[0].0.as_str(), "bravo");
        assert_eq!(current[0].1, original[0].1);
        assert_eq!(current[1], original[1]);
    }

    #[test]
    fn admitted_read_pin_blocks_replacement_until_original_release() {
        let provider = provider([0x21; IMAGE_BYTES]);
        let mut service = BlockService::<1, 2>::new();
        service.register_device(provider.descriptor()).unwrap();
        let reader = service
            .grant(provider.descriptor().id(), owner(7), BlockRights::READ)
            .unwrap();
        let writer = service
            .grant(provider.descriptor().id(), owner(8), BlockRights::WRITE)
            .unwrap();
        let pin = provider.issue(&service, reader, owner(7)).unwrap();
        let mut output = [0; BLOCK_BYTES];
        pin.read(1, &mut output).unwrap();
        assert_eq!(output, [0x21; BLOCK_BYTES]);
        assert_eq!(
            provider.publish(&service, writer, owner(8), [0x43; IMAGE_BYTES]),
            Err(PinError::Busy)
        );
        pin.read(0, &mut output).unwrap();
        assert_eq!(output, [0x21; BLOCK_BYTES]);
        assert!(pin.release().is_ok());
        service.revoke(reader, owner(7)).unwrap();
        assert_eq!(
            provider.publish(&service, writer, owner(8), [0x43; IMAGE_BYTES]),
            Ok(2)
        );
        assert!(matches!(
            provider.issue(&service, reader, owner(7)),
            Err(PinError::Session(BlockServiceError::StaleHandle))
        ));
        let next_reader = service
            .grant(provider.descriptor().id(), owner(7), BlockRights::READ)
            .unwrap();
        let successor = provider.issue(&service, next_reader, owner(7)).unwrap();
        successor.read(0, &mut output).unwrap();
        assert_eq!(output, [0x43; BLOCK_BYTES]);
        assert!(successor.release().is_ok());
    }

    #[test]
    fn unsupported_and_foreign_sessions_refuse_before_output() {
        let descriptor = provider([0; IMAGE_BYTES]).descriptor();
        let unsupported = HostedProvider::<IMAGE_BYTES>::unsupported(descriptor);
        let owned = provider([0x32; IMAGE_BYTES]);
        let sibling_descriptor =
            BlockDeviceDescriptor::new(BlockDeviceId::new(18).unwrap(), BLOCK_BYTES as u32, 2)
                .unwrap();
        let sibling = HostedProvider::owned(sibling_descriptor, [0x64; IMAGE_BYTES]).unwrap();
        let mut service = BlockService::<2, 2>::new();
        service.register_device(descriptor).unwrap();
        service.register_device(sibling.descriptor()).unwrap();
        let reader = service
            .grant(descriptor.id(), owner(7), BlockRights::READ)
            .unwrap();
        let writer = service
            .grant(descriptor.id(), owner(8), BlockRights::WRITE)
            .unwrap();
        assert!(matches!(
            unsupported.issue(&service, reader, owner(7)),
            Err(PinError::Unsupported)
        ));
        assert!(matches!(
            sibling.issue(&service, reader, owner(7)),
            Err(PinError::WrongDevice)
        ));
        assert!(matches!(
            owned.issue(&service, writer, owner(8)),
            Err(PinError::Session(BlockServiceError::Denied))
        ));
        assert!(matches!(
            owned.issue(&service, reader, owner(8)),
            Err(PinError::Session(BlockServiceError::Denied))
        ));
        let pin = owned.issue(&service, reader, owner(7)).unwrap();
        let mut output = [0xa5; BLOCK_BYTES];
        assert_eq!(pin.read(2, &mut output), Err(PinError::InvalidRange));
        assert_eq!(output, [0; BLOCK_BYTES]);
        assert!(pin.release().is_ok());
    }

    #[test]
    fn original_session_pin_spans_recovery_verified_extent_and_bounded_copy() {
        const N: usize = 11 * BLOCK_BYTES;
        let image = recovered_file_image();
        let descriptor =
            BlockDeviceDescriptor::new(BlockDeviceId::new(29).unwrap(), BLOCK_BYTES as u32, 11)
                .unwrap();
        let provider = HostedProvider::<N>::owned(descriptor, image).unwrap();
        let mut service = BlockService::<1, 2>::new();
        service.register_device(provider.descriptor()).unwrap();
        let reader = service
            .grant(descriptor.id(), owner(7), BlockRights::READ)
            .unwrap();
        let writer = service
            .grant(descriptor.id(), owner(8), BlockRights::WRITE)
            .unwrap();
        let pin = provider.issue(&service, reader, owner(7)).unwrap();

        let mut header_block = [0; BLOCK_BYTES];
        pin.read(0, &mut header_block).unwrap();
        let header = VolumeHeader::decode(&header_block[..VOLUME_HEADER_BYTES]).unwrap();
        let mut primary = [0; BLOCK_BYTES];
        let mut secondary = [0; BLOCK_BYTES];
        pin.read(header.primary_superblock(), &mut primary).unwrap();
        pin.read(header.secondary_superblock(), &mut secondary)
            .unwrap();
        let mut metadata_scratch = [0; BLOCK_BYTES];
        let recovered = recover_reachable_from_exact_reader::<_, 32, 16, 16, 16>(
            header,
            &primary[..SUPERBLOCK_BYTES],
            &secondary[..SUPERBLOCK_BYTES],
            &pin,
            &mut metadata_scratch,
        )
        .unwrap();
        let file = StorageObjectId::new(header.volume(), 7).unwrap();
        let selected = recovered.select_file(file).unwrap();
        assert_eq!(selected.root_generation(), 5);
        assert_eq!(selected.generation(), 3);

        let mut output = [0xa5; 5];
        let copied = selected.file_state().read_verified_ranges(
            2 * BLOCK_BYTES as u64,
            &mut output,
            |record, offset, destination| {
                if record.block_count() != 1 {
                    return Err(PinError::InvalidRange);
                }
                let mut complete = [0; BLOCK_BYTES];
                pin.read(
                    record.physical_block().ok_or(PinError::InvalidRange)?,
                    &mut complete,
                )?;
                if Sha3_256::digest(&complete) != record.content_digest() {
                    complete.fill(0);
                    return Err(PinError::WrongDigest);
                }
                let start = usize::try_from(offset).map_err(|_| PinError::InvalidRange)?;
                let source = complete
                    .get(
                        start
                            ..start
                                .checked_add(destination.len())
                                .ok_or(PinError::InvalidRange)?,
                    )
                    .ok_or(PinError::InvalidRange)?;
                destination.copy_from_slice(source);
                complete.fill(0);
                Ok(())
            },
        );
        assert_eq!(copied, Ok(5));
        assert_eq!(output, [b'B'; 5]);
        assert_eq!(
            provider.publish(&service, writer, owner(8), recovered_file_image()),
            Err(PinError::Busy)
        );
        assert!(pin.release().is_ok());
        assert_eq!(
            provider.publish(&service, writer, owner(8), recovered_file_image()),
            Ok(2)
        );
    }

    #[test]
    fn owned_cow_keeps_selected_file_verified_after_successor_and_reclaims_on_release() {
        const N: usize = 11 * BLOCK_BYTES;
        let image = recovered_file_image();
        let descriptor =
            BlockDeviceDescriptor::new(BlockDeviceId::new(29).unwrap(), BLOCK_BYTES as u32, 11)
                .unwrap();
        let mut service = BlockService::<1, 2>::new();
        service.register_device(descriptor).unwrap();
        let reader = service.grant(descriptor.id(), owner(7), BlockRights::READ).unwrap();
        let writer = service.grant(descriptor.id(), owner(8), BlockRights::WRITE).unwrap();
        let backing = OwnedMemoryCowBlock::from_admitted(service, reader, owner(7), image)
            .ok().unwrap();
        let old = backing.pin().unwrap();
        assert_eq!(old.generation(), 1);

        let mut successor = image;
        successor[10 * BLOCK_BYTES..].fill(b'C');
        assert_eq!(backing.publish(writer, owner(8), successor), Ok(2));
        assert_eq!(
            backing.publish(writer, owner(9), [0x33; N]).unwrap_err().0,
            OwnedMemoryCowError::Session(BlockServiceError::Denied)
        );
        assert_eq!(backing.publish(writer, owner(8), [0x44; N]), Ok(3));
        assert_eq!(backing.reclaim_inactive(), Ok(true));

        let mut header_block = [0; BLOCK_BYTES];
        old.read(0, &mut header_block).unwrap();
        let header = VolumeHeader::decode(&header_block[..VOLUME_HEADER_BYTES]).unwrap();
        let mut primary = [0; BLOCK_BYTES];
        let mut secondary = [0; BLOCK_BYTES];
        old.read(header.primary_superblock(), &mut primary).unwrap();
        old.read(header.secondary_superblock(), &mut secondary).unwrap();
        let mut metadata_scratch = [0; BLOCK_BYTES];
        let recovered = recover_reachable_from_exact_reader::<_, 32, 16, 16, 16>(
            header,
            &primary[..SUPERBLOCK_BYTES],
            &secondary[..SUPERBLOCK_BYTES],
            &old,
            &mut metadata_scratch,
        ).unwrap();
        let file = StorageObjectId::new(header.volume(), 7).unwrap();
        let selected = recovered.select_file(file).unwrap();
        let mut output = [0xa5; 5];
        let copied = selected.file_state().read_verified_ranges(
            2 * BLOCK_BYTES as u64,
            &mut output,
            |record, offset, destination| {
                let mut complete = [0; BLOCK_BYTES];
                old.read(record.physical_block().ok_or(OwnedMemoryCowError::InvalidRange)?,
                    &mut complete)?;
                if Sha3_256::digest(&complete) != record.content_digest() {
                    return Err(OwnedMemoryCowError::InvalidRange);
                }
                let start = usize::try_from(offset).map_err(|_| OwnedMemoryCowError::InvalidRange)?;
                let end = start.checked_add(destination.len())
                    .ok_or(OwnedMemoryCowError::InvalidRange)?;
                destination.copy_from_slice(
                    complete.get(start..end).ok_or(OwnedMemoryCowError::InvalidRange)?
                );
                Ok(())
            },
        );
        assert_eq!(copied, Ok(5));
        assert_eq!(output, [b'B'; 5]);

        let fresh = backing.pin().unwrap();
        assert_eq!(fresh.generation(), 3);
        let mut changed = [0; BLOCK_BYTES];
        fresh.read(10, &mut changed).unwrap();
        assert_eq!(changed, [0x44; BLOCK_BYTES]);
        old.release();
        assert_eq!(backing.reclaim_inactive(), Ok(true));
        fresh.read(10, &mut changed).unwrap();
        assert_eq!(changed, [0x44; BLOCK_BYTES]);
        backing.revoke_original_read().unwrap();
        changed.fill(0xa5);
        assert_eq!(
            fresh.read(10, &mut changed),
            Err(OwnedMemoryCowError::Session(BlockServiceError::StaleHandle))
        );
        assert_eq!(changed, [0; BLOCK_BYTES]);
        fresh.release();
    }

    #[test]
    fn full_file_copy_requires_an_exact_bounded_destination() {
        const N: usize = 11 * BLOCK_BYTES;
        let descriptor =
            BlockDeviceDescriptor::new(BlockDeviceId::new(43).unwrap(), BLOCK_BYTES as u32, 11)
                .unwrap();
        let mut service = BlockService::<1, 2>::new();
        service.register_device(descriptor).unwrap();
        let reader = service.grant(descriptor.id(), owner(7), BlockRights::READ).unwrap();
        let backing = OwnedMemoryCowBlocks::<N, BLOCK_BYTES, 2, 2>::from_admitted(
            service, reader, owner(7), recovered_file_image(),
        ).ok().unwrap();
        let pin = backing.pin().unwrap();
        let recovered = pin.recover_image::<32, 16, 16, 16>().unwrap();
        let file = StorageObjectId::new(VolumeId::new([7; 16]).unwrap(), 7).unwrap();

        // copy_file requests every byte in the destination. It must refuse an
        // overlong full-file request rather than return a truncated success.
        let mut overlong = [0xa5; 2 * BLOCK_BYTES + 6];
        assert_eq!(
            recovered.copy_file(file, 0, &mut overlong),
            Err(crate::OwnedCowFileError::Read(crate::FileReadError::OutOfRange))
        );
        assert_eq!(overlong, [0; 2 * BLOCK_BYTES + 6]);

        let mut exact = [0xa5; 2 * BLOCK_BYTES + 5];
        assert_eq!(recovered.copy_file(file, 0, &mut exact), Ok(exact.len()));
        assert_eq!(&exact[..BLOCK_BYTES], &[b'A'; BLOCK_BYTES]);
        assert_eq!(&exact[BLOCK_BYTES..2 * BLOCK_BYTES], &[0; BLOCK_BYTES]);
        assert_eq!(&exact[2 * BLOCK_BYTES..], b"BBBBB");
        drop(recovered);
        pin.release();
    }

    #[test]
    fn block_overlay_pin_keeps_recovered_extents_stable_across_successor_range() {
        const N: usize = 11 * BLOCK_BYTES;
        let descriptor =
            BlockDeviceDescriptor::new(BlockDeviceId::new(31).unwrap(), BLOCK_BYTES as u32, 11)
                .unwrap();
        let mut service = BlockService::<1, 2>::new();
        service.register_device(descriptor).unwrap();
        let reader = service.grant(descriptor.id(), owner(7), BlockRights::READ).unwrap();
        let writer = service.grant(descriptor.id(), owner(8), BlockRights::WRITE).unwrap();
        let backing = OwnedMemoryCowBlocks::<N, BLOCK_BYTES, 2, 2>::from_admitted(
            service,
            reader,
            owner(7),
            recovered_file_image(),
        )
        .ok()
        .unwrap();
        let original = backing.pin().unwrap();
        assert_eq!(original.generation(), 1);

        let recovered = original.recover_image::<32, 16, 16, 16>().unwrap();
        let file = StorageObjectId::new(VolumeId::new([7; 16]).unwrap(), 7).unwrap();
        let absent = StorageObjectId::new(VolumeId::new([7; 16]).unwrap(), 8).unwrap();
        let mut denied = [0xa5; 5];
        assert_eq!(
            recovered.copy_file(absent, 0, &mut denied),
            Err(crate::OwnedCowFileError::MissingFile)
        );
        assert_eq!(denied, [0; 5]);

        // Both data extents change in one successor, after selection and before
        // verified copy. The original selected state must use its original pin.
        assert_eq!(
            backing.publish_range(writer, owner(8), (10 * BLOCK_BYTES - 2) as u64, &[b'C'; 4]),
            Ok(2)
        );
        let fresh = backing.pin().unwrap();
        assert_eq!(fresh.generation(), 2);
        let mut crossing = [0; 2 * BLOCK_BYTES];
        fresh.read(9, &mut crossing).unwrap();
        assert_eq!(&crossing[..BLOCK_BYTES - 2], &[b'A'; BLOCK_BYTES - 2]);
        assert_eq!(&crossing[BLOCK_BYTES - 2..BLOCK_BYTES + 2], &[b'C'; 4]);
        assert_eq!(&crossing[BLOCK_BYTES + 2..], &[b'B'; BLOCK_BYTES - 2]);

        let mut output = [0xa5; 2 * BLOCK_BYTES + 5];
        assert_eq!(recovered.copy_file(file, 0, &mut output), Ok(output.len()));
        assert_eq!(&output[..BLOCK_BYTES], &[b'A'; BLOCK_BYTES]);
        assert_eq!(&output[BLOCK_BYTES..2 * BLOCK_BYTES], &[0; BLOCK_BYTES]);
        assert_eq!(&output[2 * BLOCK_BYTES..], &[b'B'; 5]);

        output.fill(0xa5);
        let fresh_recovered = fresh.recover_image::<32, 16, 16, 16>().unwrap();
        assert!(fresh_recovered.copy_file(file, 0, &mut output).is_err());
        assert_eq!(output, [0; 2 * BLOCK_BYTES + 5]);
        assert_eq!(recovered.copy_file(file, 0, &mut output), Ok(output.len()));
        assert_eq!(&output[..BLOCK_BYTES], &[b'A'; BLOCK_BYTES]);
        assert_eq!(&output[2 * BLOCK_BYTES..], &[b'B'; 5]);
        drop(recovered);
        original.release();
        assert_eq!(backing.reclaim_inactive(), Ok(true));
        fresh.read(9, &mut crossing).unwrap();
        assert_eq!(&crossing[BLOCK_BYTES - 2..BLOCK_BYTES + 2], &[b'C'; 4]);
        backing.revoke_original_read().unwrap();
        let mut empty = [];
        assert_eq!(
            fresh_recovered.copy_file(file, 0, &mut empty),
            Err(crate::OwnedCowFileError::Session(OwnedMemoryCowError::Session(
                BlockServiceError::StaleHandle
            )))
        );
        drop(fresh_recovered);
        fresh.release();
    }

    #[test]
    fn scoped_root_file_open_keeps_the_checked_grant_and_original_pin() {
        use crate::{OwnedCowCheckedOpenError, StorageAuthorityTable, StorageRights};
        use core::cell::RefCell;

        const N: usize = 11 * BLOCK_BYTES;
        let descriptor =
            BlockDeviceDescriptor::new(BlockDeviceId::new(39).unwrap(), BLOCK_BYTES as u32, 11)
                .unwrap();
        let mut blocks = BlockService::<1, 2>::new();
        blocks.register_device(descriptor).unwrap();
        let reader = blocks.grant(descriptor.id(), owner(7), BlockRights::READ).unwrap();
        let writer = blocks.grant(descriptor.id(), owner(8), BlockRights::WRITE).unwrap();
        let backing = OwnedMemoryCowBlocks::<N, BLOCK_BYTES, 2, 2>::from_admitted(
            blocks, reader, owner(7), recovered_file_image(),
        ).ok().unwrap();
        let pin = backing.pin().unwrap();
        let recovered = pin.recover_image::<32, 16, 16, 16>().unwrap();
        let mut table = RefCell::new(StorageAuthorityTable::<4>::new());
        let root = StorageObjectId::new(VolumeId::new([7; 16]).unwrap(), 1).unwrap();
        let without_open = table.get_mut().insert(
            root, StorageObjectKind::Directory, StorageRights::LOOKUP, owner(7),
        ).unwrap();
        let root_grant = table.get_mut().insert(
            root, StorageObjectKind::Directory,
            StorageRights::LOOKUP.union(StorageRights::OPEN_CHILD), owner(7),
        ).unwrap();

        let name = StorageName::new("sparse").unwrap();
        let denied = recovered.with_checked_root_file::<16, _, _>(
            &mut table, without_open, owner(7), name, |_| panic!("LOOKUP is not OPEN_CHILD"),
        );
        assert!(matches!(denied, Err(OwnedCowCheckedOpenError::Directory(_))));
        let wrong_owner = recovered.with_checked_root_file::<16, _, _>(
            &mut table, root_grant, owner(9), name, |_| panic!("foreign principal"),
        );
        assert!(matches!(wrong_owner, Err(OwnedCowCheckedOpenError::Directory(_))));

        let (child, object) = recovered.with_checked_root_file::<16, _, _>(
            &mut table, root_grant, owner(7), name, |mut file| {
                let version = file.version().unwrap();
                assert_eq!(version.generation(), 3);
                assert_eq!(
                    backing.publish_range(writer, owner(8), (10 * BLOCK_BYTES - 2) as u64, &[b'C'; 4]),
                    Ok(2),
                );
                let fresh = backing.pin().unwrap();
                let mut block = [0; BLOCK_BYTES];
                fresh.read(10, &mut block).unwrap();
                assert_eq!(&block[..2], &[b'C'; 2]);
                // Exercise exact positional reads from the original scoped
                // checked file after a successor has become visible elsewhere.
                let mut first = [0xa5; 4];
                file.read_at((BLOCK_BYTES - 2) as u64, &mut first).unwrap();
                assert_eq!(first, [b'A', b'A', 0, 0]);
                let mut second = [0xa5; 4];
                file.read_at((2 * BLOCK_BYTES - 2) as u64, &mut second).unwrap();
                assert_eq!(second, [0, 0, b'B', b'B']);
                assert_eq!(file.version().unwrap(), version);
                let snapshot = file.collect_owned::<{ 2 * BLOCK_BYTES + 5 }>().unwrap();
                assert_eq!(&snapshot.bytes()[..BLOCK_BYTES], &[b'A'; BLOCK_BYTES]);
                assert_eq!(&snapshot.bytes()[BLOCK_BYTES..2 * BLOCK_BYTES], &[0; BLOCK_BYTES]);
                assert_eq!(&snapshot.bytes()[2 * BLOCK_BYTES..], &[b'B'; 5]);
                assert_eq!(snapshot.version(), version);
                backing.revoke_original_read().unwrap();
                assert!(file.version().is_err());
                let mut output = [0xa5; 5];
                assert!(file.read_at(0, &mut output).is_err());
                assert_eq!(output, [0; 5]);
                (snapshot.opened(), version.object())
            },
        ).unwrap();
        assert_eq!(object, StorageObjectId::new(VolumeId::new([7; 16]).unwrap(), 7).unwrap());
        assert!(
            table.get_mut().authorize(child, owner(7), StorageObjectKind::File, StorageRights::READ)
                .is_err()
        );
        assert!(table.get_mut().authorize(
            root_grant, owner(7), StorageObjectKind::Directory, StorageRights::LOOKUP,
        ).is_ok());
        drop(recovered);
        pin.release();
    }
    #[test]
    fn short_file_read_refusal_closes_child_without_releasing_original_pin() {
        use crate::{ApplicationFileReadError, FileReadError, StorageAuthorityTable, StorageRights};
        use core::cell::RefCell;

        const N: usize = 11 * BLOCK_BYTES;
        let descriptor =
            BlockDeviceDescriptor::new(BlockDeviceId::new(41).unwrap(), BLOCK_BYTES as u32, 11)
                .unwrap();
        let mut blocks = BlockService::<1, 2>::new();
        blocks.register_device(descriptor).unwrap();
        let reader = blocks.grant(descriptor.id(), owner(7), BlockRights::READ).unwrap();
        let writer = blocks.grant(descriptor.id(), owner(8), BlockRights::WRITE).unwrap();
        let backing = OwnedMemoryCowBlocks::<N, BLOCK_BYTES, 2, 2>::from_admitted(
            blocks, reader, owner(7), recovered_file_image(),
        ).ok().unwrap();
        let pin = backing.pin().unwrap();
        let original_generation = pin.generation();
        let recovered = pin.recover_image::<32, 16, 16, 16>().unwrap();
        let mut table = RefCell::new(StorageAuthorityTable::<2>::new());
        let root = StorageObjectId::new(VolumeId::new([7; 16]).unwrap(), 1).unwrap();
        let root_grant = table.get_mut().insert(
            root, StorageObjectKind::Directory,
            StorageRights::LOOKUP.union(StorageRights::OPEN_CHILD), owner(7),
        ).unwrap();
        let name = StorageName::new("sparse").unwrap();

        // The file ends five bytes into its final block. A request crossing
        // that end fails and clears the destination, but must not retire the
        // original generation pin owned outside this checked file scope.
        let refused: Result<(), ()> = recovered.with_checked_root_file::<16, _, _>(
            &mut table, root_grant, owner(7), name, |mut file| {
                let mut output = [0xa5; 2];
                assert!(matches!(
                    file.read_at((2 * BLOCK_BYTES + 4) as u64, &mut output),
                    Err(ApplicationFileReadError::File(FileReadError::OutOfRange))
                ));
                assert_eq!(output, [0; 2]);
                Err(())
            },
        ).unwrap();
        assert_eq!(refused, Err(()));
        assert!(table.get_mut().has_capacity());
        assert_eq!(pin.generation(), original_generation);

        backing.publish_range(writer, owner(8), (10 * BLOCK_BYTES) as u64, b"C").unwrap();
        let second_generation = recovered.with_checked_root_file::<16, _, _>(
            &mut table, root_grant, owner(7), name, |mut file| {
                let mut output = [0xa5; 5];
                file.read_at((2 * BLOCK_BYTES) as u64, &mut output).unwrap();
                assert_eq!(&output, b"BBBBB");
                file.version().unwrap().generation()
            },
        ).unwrap();
        assert_eq!(second_generation, 3);
        assert!(table.get_mut().has_capacity());
        drop(recovered);
        pin.release();
        assert_eq!(backing.reclaim_inactive(), Ok(true));
    }

    #[test]
    fn scoped_root_file_open_reuses_slot_after_callback_refusal() {
        use crate::{
            DirectoryError, OwnedCowCheckedOpenError, StorageAuthorityError,
            StorageAuthorityTable, StorageRights,
        };
        use core::cell::RefCell;

        const N: usize = 11 * BLOCK_BYTES;
        let descriptor =
            BlockDeviceDescriptor::new(BlockDeviceId::new(39).unwrap(), BLOCK_BYTES as u32, 11)
                .unwrap();
        let mut blocks = BlockService::<1, 2>::new();
        blocks.register_device(descriptor).unwrap();
        let reader = blocks.grant(descriptor.id(), owner(7), BlockRights::READ).unwrap();
        let writer = blocks.grant(descriptor.id(), owner(8), BlockRights::WRITE).unwrap();
        let backing = OwnedMemoryCowBlocks::<N, BLOCK_BYTES, 2, 2>::from_admitted(
            blocks, reader, owner(7), recovered_file_image(),
        ).ok().unwrap();
        let pin = backing.pin().unwrap();
        let recovered = pin.recover_image::<32, 16, 16, 16>().unwrap();
        let mut table = RefCell::new(StorageAuthorityTable::<2>::new());
        let root = StorageObjectId::new(VolumeId::new([7; 16]).unwrap(), 1).unwrap();
        let root_grant = table.get_mut().insert(
            root, StorageObjectKind::Directory,
            StorageRights::LOOKUP.union(StorageRights::OPEN_CHILD), owner(7),
        ).unwrap();
        let filler = table.get_mut().insert(
            root, StorageObjectKind::Directory, StorageRights::LOOKUP, owner(9),
        ).unwrap();
        let name = StorageName::new("sparse").unwrap();
        assert!(matches!(
            recovered.with_checked_root_file::<16, _, _>(
                &mut table, root_grant, owner(7), name, |_| panic!("full table invoked callback"),
            ),
            Err(OwnedCowCheckedOpenError::Directory(
                DirectoryError::Authority(StorageAuthorityError::Full)
            ))
        ));
        table.get_mut().revoke(filler, owner(9)).unwrap();

        let refused: Result<(), _> = recovered.with_checked_root_file::<16, _, _>(
            &mut table, root_grant, owner(7), name,
            |mut file| Err(file.collect_owned::<{ 2 * BLOCK_BYTES + 5 }>().unwrap().opened()),
        ).unwrap();
        let retired = refused.unwrap_err();
        let immediate = recovered.with_checked_root_file::<16, _, _>(
            &mut table, root_grant, owner(7), name, |mut file| {
                let snapshot = file.collect_owned::<{ 2 * BLOCK_BYTES + 5 }>().unwrap();
                assert_eq!(&snapshot.bytes()[2 * BLOCK_BYTES..], b"BBBBB");
                snapshot.opened()
            },
        ).unwrap();
        assert_ne!(immediate, retired);
        assert!(matches!(
            recovered.with_checked_root_file::<16, _, _>(
                &mut table, root_grant, owner(9), name, |_| panic!("peer invoked callback"),
            ),
            Err(OwnedCowCheckedOpenError::Directory(_))
        ));
        for principal in [owner(7), owner(9)] {
            for child in [retired, immediate] {
                assert!(table.get_mut().authorize(
                    child, principal, StorageObjectKind::File, StorageRights::READ,
                ).is_err());
            }
        }

        assert!(table.get_mut().authorize(
            retired, owner(7), StorageObjectKind::File, StorageRights::READ,
        ).is_err());

        assert_eq!(
            backing.publish_range(writer, owner(8), (10 * BLOCK_BYTES) as u64, b"C"),
            Ok(2),
        );
        let fresh = backing.pin().unwrap();
        let mut block = [0; BLOCK_BYTES];
        fresh.read(10, &mut block).unwrap();
        assert_eq!(block[0], b'C');

        let next = recovered.with_checked_root_file::<16, _, _>(
            &mut table, root_grant, owner(7), name, |mut file| {
                let snapshot = file.collect_owned::<{ 2 * BLOCK_BYTES + 5 }>().unwrap();
                assert_eq!(&snapshot.bytes()[2 * BLOCK_BYTES..], b"BBBBB");
                snapshot.opened()
            },
        ).unwrap();
        assert_ne!(next, retired);
        for child in [retired, next] {
            assert!(table.get_mut().authorize(
                child, owner(7), StorageObjectKind::File, StorageRights::READ,
            ).is_err());
        }
        assert_eq!(table.get_mut().authorize(
            root_grant, owner(7), StorageObjectKind::Directory, StorageRights::LOOKUP,
        ), Ok(root));
    }

    #[test]
    fn block_overlay_reuses_oldest_slot_without_retiring_pinned_successors() {
        const N: usize = BLOCK_BYTES;
        let descriptor = BlockDeviceDescriptor::new(
            BlockDeviceId::new(40).unwrap(), BLOCK_BYTES as u32, 1,
        ).unwrap();
        let mut service = BlockService::<1, 2>::new();
        service.register_device(descriptor).unwrap();
        let reader = service.grant(descriptor.id(), owner(7), BlockRights::READ).unwrap();
        let writer = service.grant(descriptor.id(), owner(8), BlockRights::WRITE).unwrap();
        let backing = OwnedMemoryCowBlocks::<N, BLOCK_BYTES, 3, 2>::from_admitted(
            service, reader, owner(7), [0x10; N],
        ).ok().unwrap();

        let original = backing.pin().unwrap();
        assert_eq!(backing.publish_block(writer, owner(8), 0, [0x21; N]), Ok(2));
        let successor = backing.pin().unwrap();
        let mut output = [0; N];
        original.read(0, &mut output).unwrap();
        assert_eq!(output, [0x10; N]);
        assert_eq!(backing.publish_block(writer, owner(8), 0, [0x32; N]), Ok(3));
        let current = backing.pin().unwrap();

        let refused = backing.publish_block(writer, owner(8), 0, [0x43; N]).unwrap_err();
        assert_eq!(refused, (OwnedMemoryCowError::Capacity, [0x43; N]));
        assert_eq!(backing.pin().unwrap().generation(), 3);
        for (view, byte) in [(&original, 0x10), (&successor, 0x21), (&current, 0x32)] {
            view.read(0, &mut output).unwrap();
            assert_eq!(output, [byte; N]);
        }

        original.release();
        assert_eq!(backing.publish_block(writer, owner(8), 0, refused.1), Ok(4));
        let latest = backing.pin().unwrap();
        for (view, byte) in [(&successor, 0x21), (&current, 0x32), (&latest, 0x43)] {
            view.read(0, &mut output).unwrap();
            assert_eq!(output, [byte; N]);
        }
    }

    #[test]
    fn owned_cow_recycles_only_unpinned_intermediate_generations() {
        const N: usize = 11 * BLOCK_BYTES;
        let descriptor =
            BlockDeviceDescriptor::new(BlockDeviceId::new(30).unwrap(), BLOCK_BYTES as u32, 11)
                .unwrap();
        let mut service = BlockService::<1, 2>::new();
        service.register_device(descriptor).unwrap();
        let reader = service.grant(descriptor.id(), owner(7), BlockRights::READ).unwrap();
        let writer = service.grant(descriptor.id(), owner(8), BlockRights::WRITE).unwrap();
        let backing = OwnedMemoryCowBlock::from_admitted(service, reader, owner(7), [0x11; N])
            .ok().unwrap();
        let original = backing.pin().unwrap();
        assert_eq!(backing.publish(writer, owner(8), [0x22; N]), Ok(2));
        let intermediate = backing.pin().unwrap();
        assert_eq!(backing.publish(writer, owner(8), [0x33; N]), Ok(3));

        let refused = backing.publish(writer, owner(8), [0x44; N]).unwrap_err();
        assert_eq!(refused, (OwnedMemoryCowError::Capacity, [0x44; N]));
        assert_eq!(backing.reclaim_inactive(), Ok(false));
        let mut block = [0; BLOCK_BYTES];
        original.read(0, &mut block).unwrap();
        assert_eq!(block, [0x11; BLOCK_BYTES]);
        intermediate.read(0, &mut block).unwrap();
        assert_eq!(block, [0x22; BLOCK_BYTES]);

        intermediate.release();
        assert_eq!(backing.publish(writer, owner(8), refused.1), Ok(4));
        let current = backing.pin().unwrap();
        assert_eq!(current.generation(), 4);
        original.read(0, &mut block).unwrap();
        assert_eq!(block, [0x11; BLOCK_BYTES]);
        current.read(0, &mut block).unwrap();
        assert_eq!(block, [0x44; BLOCK_BYTES]);
        assert_eq!(backing.reclaim_inactive(), Ok(true));
        original.read(0, &mut block).unwrap();
        assert_eq!(block, [0x11; BLOCK_BYTES]);
        original.release();
        assert_eq!(backing.reclaim_inactive(), Ok(true));
        current.read(0, &mut block).unwrap();
        assert_eq!(block, [0x44; BLOCK_BYTES]);
        current.release();
        assert_eq!(backing.reclaim_inactive(), Ok(false));
    }

    #[test]
    fn borrowed_directory_origin_distinguishes_equal_snapshot_instances() {
        use crate::OwnedMemoryCowBlocksRead;

        const N: usize = 11 * BLOCK_BYTES;
        struct Origin<'pin, 'owner> {
            pin: &'pin OwnedMemoryCowBlocksRead<'owner, N, BLOCK_BYTES, 2, 2>,
            root: DirectoryMetadata,
        }

        impl<'pin, 'owner> Origin<'pin, 'owner> {
            // The fixture's two declared root slots both refer to block 3.
            // This constructor is confined to the fixture and issues no rights.
            fn from_fixture(pin: &'pin OwnedMemoryCowBlocksRead<'owner, N, BLOCK_BYTES, 2, 2>) -> Self {
                let mut block = [0; BLOCK_BYTES];
                pin.read(0, &mut block).unwrap();
                let header = VolumeHeader::decode(&block[..VOLUME_HEADER_BYTES]).unwrap();
                pin.read(3, &mut block).unwrap();
                let root = DirectoryMetadata::decode(&block[..DIRECTORY_METADATA_BYTES], header).unwrap();
                Self { pin, root }
            }

            // Reference identity lasts only for this live borrowed pin. It cannot
            // serve as a persistent ID, transport token, or directory permission.
            fn same_source(&self, other: &Self) -> bool {
                core::ptr::eq(self.pin, other.pin)
                    && self.root.object() == other.root.object()
                    && self.root.generation() == other.root.generation()
            }
        }

        let backing = || {
            let descriptor =
                BlockDeviceDescriptor::new(BlockDeviceId::new(42).unwrap(), BLOCK_BYTES as u32, 11)
                    .unwrap();
            let mut service = BlockService::<1, 2>::new();
            service.register_device(descriptor).unwrap();
            let reader = service.grant(descriptor.id(), owner(7), BlockRights::READ).unwrap();
            OwnedMemoryCowBlocks::<N, BLOCK_BYTES, 2, 2>::from_admitted(
                service, reader, owner(7), recovered_file_image(),
            ).ok().unwrap()
        };
        let first = backing();
        let second = backing();
        let pin = first.pin().unwrap();
        let fresh = first.pin().unwrap();
        let foreign = second.pin().unwrap();
        let first_origin = Origin::from_fixture(&pin);
        for other in [&fresh, &foreign] {
            let other_origin = Origin::from_fixture(other);
            assert_eq!(first_origin.root.object(), other_origin.root.object());
            assert_eq!(first_origin.root.generation(), other_origin.root.generation());
            assert_eq!(pin.generation(), other.generation());
            assert!(!first_origin.same_source(&other_origin));
        }
        assert!(first_origin.same_source(&Origin::from_fixture(&pin)));
    }
}
