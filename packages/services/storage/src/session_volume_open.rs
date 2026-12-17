//! A read-only volume open through one original, admitted block session.
//!
//! This owner retains the session-backed device and its validated reachable
//! root. It is not a filesystem-provider mount or a file access grant.

use crate::{
    BlockService, BlockServiceBackend, BlockServiceError, BlockSessionHandle, BlockVolume,
    BlockVolumeError, MetadataError, RecoveredReachableState, RecoveredSuperblock, RecoveryError,
    SUPERBLOCK_BYTES, ServicedBlockDevice, StorageBlockDevice, StorageObjectId, StoragePrincipal,
    VOLUME_HEADER_BYTES, VolumeHeader, recover_reachable_state,
};

pub struct SessionVolumeOpenScratch<'a> {
    pub volume: &'a mut [u8],
    pub primary: &'a mut [u8],
    pub secondary: &'a mut [u8],
    pub metadata: &'a mut [u8],
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SessionVolumeOpenError<E> {
    Session(BlockServiceError<core::convert::Infallible>),
    Scratch,
    HeaderRead(BlockServiceError<E>),
    Header(MetadataError),
    Geometry,
    Volume(BlockVolumeError<BlockServiceError<E>>),
    Recovery(RecoveryError<BlockVolumeError<BlockServiceError<E>>>),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SessionVolumeReadError<E> {
    InvalidScratch,
    Read(BlockServiceError<E>),
    HeaderChanged,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SessionFileBorrowError {
    Session(BlockServiceError<core::convert::Infallible>),
    MissingFile,
    ImmutableBackingUnavailable,
}

/// One borrowed selection from the original recovered volume owner. This
/// retains the session and graph, but cannot issue a mounted byte lease.
pub struct SessionFileBorrow<
    's,
    'a,
    B: BlockServiceBackend,
    const D: usize,
    const S: usize,
    const E: usize,
    const O: usize,
> {
    owner: &'s mut SessionVolumeOwner<'a, B, D, S, E, O>,
    object: StorageObjectId,
}

impl<B: BlockServiceBackend, const D: usize, const S: usize, const E: usize, const O: usize>
    SessionFileBorrow<'_, '_, B, D, S, E, O>
{
    /// Descriptive identity from this owner's selected root, not a READ grant.
    pub fn identity(&self) -> (StorageObjectId, u64, u64) {
        let selected = self
            .owner
            .recovered
            .select_file(self.object)
            .expect("borrowed file remains in owner");
        (
            selected.object(),
            selected.generation(),
            selected.root_generation(),
        )
    }

    /// No installed backend currently pins an immutable generation. Clear the
    /// destination and refuse rather than verify one read and copy another.
    pub fn copy_bounded(&mut self, output: &mut [u8]) -> Result<(), SessionFileBorrowError> {
        output.fill(0);
        Err(SessionFileBorrowError::ImmutableBackingUnavailable)
    }
}

/// The selected root and original session-backed device stay in one
/// non-copyable Storage owner. No mounted-file operation is exposed.
pub struct SessionVolumeOwner<
    'a,
    B: BlockServiceBackend,
    const DEVICES: usize,
    const SESSIONS: usize,
    const EXTENTS: usize,
    const OBJECTS: usize,
> {
    device: ServicedBlockDevice<'a, B, DEVICES, SESSIONS>,
    header: VolumeHeader,
    recovered: RecoveredReachableState<EXTENTS, OBJECTS>,
}

impl<
    'a,
    B: BlockServiceBackend,
    const DEVICES: usize,
    const SESSIONS: usize,
    const EXTENTS: usize,
    const OBJECTS: usize,
> SessionVolumeOwner<'a, B, DEVICES, SESSIONS, EXTENTS, OBJECTS>
{
    pub fn borrow_file(
        &mut self,
        object: StorageObjectId,
    ) -> Result<
        SessionFileBorrow<'_, 'a, B, DEVICES, SESSIONS, EXTENTS, OBJECTS>,
        SessionFileBorrowError,
    > {
        self.device
            .validate_live()
            .map_err(SessionFileBorrowError::Session)?;
        self.recovered
            .select_file(object)
            .ok_or(SessionFileBorrowError::MissingFile)?;
        Ok(SessionFileBorrow {
            owner: self,
            object,
        })
    }
    /// Reads block zero and both redundant roots through the same live
    /// session. Reachable metadata validation uses that device as well.
    /// The caller retains responsibility for the original session grant;
    /// failure neither revokes it nor substitutes a different backend.
    pub fn open<const ALLOCATIONS: usize, const DIRECTORIES: usize>(
        service: &'a BlockService<DEVICES, SESSIONS>,
        backend: &'a mut B,
        session: BlockSessionHandle,
        principal: StoragePrincipal,
        scratch: SessionVolumeOpenScratch<'_>,
    ) -> Result<Self, SessionVolumeOpenError<B::Error>> {
        let descriptor = service
            .authorized_read_descriptor(session, principal)
            .map_err(SessionVolumeOpenError::Session)?;
        let block_size = usize::try_from(descriptor.block_size())
            .map_err(|_| SessionVolumeOpenError::Scratch)?;
        if block_size < VOLUME_HEADER_BYTES || block_size < SUPERBLOCK_BYTES {
            return Err(SessionVolumeOpenError::Geometry);
        }
        let block = scratch
            .primary
            .get_mut(..block_size)
            .ok_or(SessionVolumeOpenError::Scratch)?;
        if let Err(error) = service.read_blocks(backend, session, principal, 0, block) {
            block.fill(0);
            return Err(SessionVolumeOpenError::HeaderRead(error));
        }
        let header = VolumeHeader::decode(&block[..VOLUME_HEADER_BYTES]);
        block.fill(0);
        let header = header.map_err(SessionVolumeOpenError::Header)?;
        if header.block_size() != descriptor.block_size()
            || header.block_count() != descriptor.block_count()
        {
            return Err(SessionVolumeOpenError::Geometry);
        }

        let device = ServicedBlockDevice::new(service, backend, session, principal)
            .map_err(SessionVolumeOpenError::Session)?;
        let mut volume =
            BlockVolume::new(header, header.primary_superblock(), device, scratch.volume)
                .map_err(SessionVolumeOpenError::Volume)?;
        let primary = scratch
            .primary
            .get_mut(..block_size)
            .ok_or(SessionVolumeOpenError::Scratch)?;
        let secondary = scratch
            .secondary
            .get_mut(..block_size)
            .ok_or(SessionVolumeOpenError::Scratch)?;
        volume
            .read_recovery_superblocks(primary, secondary)
            .map_err(SessionVolumeOpenError::Volume)?;
        let recovered = recover_reachable_state::<_, ALLOCATIONS, DIRECTORIES, EXTENTS, OBJECTS>(
            header,
            &primary[..SUPERBLOCK_BYTES],
            &secondary[..SUPERBLOCK_BYTES],
            &mut volume,
            scratch.metadata,
        )
        .map_err(SessionVolumeOpenError::Recovery)?;
        Ok(Self {
            device: volume.into_device(),
            header,
            recovered,
        })
    }

    /// Descriptive selected-root observation, checked against the still-live
    /// original session each time. This is not a grant to a mounted file.
    pub fn status(
        &self,
    ) -> Result<
        (VolumeHeader, RecoveredSuperblock, usize),
        BlockServiceError<core::convert::Infallible>,
    > {
        self.device.validate_live()?;
        Ok((
            self.header,
            self.recovered.selected(),
            self.recovered.file_count(),
        ))
    }

    /// Reads block zero through the retained original device. A changed
    /// header refuses the filesystem bootstrap view and clears the buffer.
    pub fn read_header_block(
        &mut self,
        output: &mut [u8],
    ) -> Result<(), SessionVolumeReadError<B::Error>> {
        if output.len() != self.header.block_size() as usize {
            output.fill(0);
            return Err(SessionVolumeReadError::InvalidScratch);
        }
        output.fill(0);
        if let Err(error) = self.device.read_blocks(0, output) {
            output.fill(0);
            return Err(SessionVolumeReadError::Read(error));
        }
        if VolumeHeader::decode(&output[..VOLUME_HEADER_BYTES]) != Ok(self.header) {
            output.fill(0);
            return Err(SessionVolumeReadError::HeaderChanged);
        }
        Ok(())
    }
}
