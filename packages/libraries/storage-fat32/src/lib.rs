#![no_std]

//! Bounded FAT32 interoperability provider for ESP/install/recovery media.
//!
//! Native MRML storage does not inherit FAT authority or namespace semantics.

#[cfg(any(test, all(feature = "hosted_volume_fixture", any(target_os = "windows", target_os = "linux"))))]
pub mod hosted_volume_fixture;

mod fixed_write;
mod open_extent;
pub use open_extent::{ExtentInspectionError, OpenFileExtent, OpenUpdateError};
pub mod provisioned_probe;
pub use fixed_write::{FixedFileWriteError, VerifiedSectorDevice, overwrite_fixed_file};

mod service_loop;
mod launch_binding;
mod dispatch_service;
mod mount_service_loop;
mod lookup_service_loop;
mod open_service_loop;
mod read_service_loop;
mod unmount_service_loop;
mod userspace_syscall_adapter;

use mrml_interface_storage_block_provider_v1::{
    decode_read_response as decode_block_read_response,
    encode_read_request as encode_block_read_request, BlockProviderReadTransport,
    BorrowedWriteView as BlockBorrowedWriteView, OpaqueHandle as BlockOpaqueHandle,
    ProtocolError as BlockProtocolError, ReadError as BlockReadError,
};
use mrml_interface_storage_filesystem_v3::{
    decode_lookup_request, decode_mount_request, decode_open_request, decode_probe_request,
    decode_read_request, decode_unmount_request, encode_lookup_response, encode_mount_response,
    encode_open_response, encode_probe_response, encode_read_response, encode_unmount_response,
    FilesystemLookupTransport, FilesystemMountTransport, FilesystemOpenTransport,
    FilesystemReadTransport, FilesystemTransport, FilesystemUnmountTransport, LookupError,
    MountError, MountResponse, OpaqueHandle, OpenError, ProbeError, ProtocolError, ReadError,
    UnmountError, LOOKUP_REQUEST_BYTES, LOOKUP_RESPONSE_BYTES, MOUNT_REQUEST_BYTES,
    MOUNT_RESPONSE_BYTES, OPEN_REQUEST_BYTES, OPEN_RESPONSE_BYTES, PROBE_REQUEST_BYTES,
    PROBE_RESPONSE_BYTES, READ_REQUEST_BYTES, READ_RESPONSE_BYTES, UNMOUNT_REQUEST_BYTES,
    UNMOUNT_RESPONSE_BYTES,
};

pub use service_loop::{
    Fat32ServiceLoop, Fat32ServiceLoopError, Fat32ServiceSyscalls, ReceivedFat32Envelope,
};
pub use launch_binding::{Fat32LaunchBinding, Fat32LaunchBindingError};
pub use dispatch_service::{
    Fat32DispatchService, Fat32DispatchServiceError, Fat32DispatchSyscalls,
    ReceivedFat32DispatchEnvelope, FAT32_DISPATCH_REQUEST_BYTES, FAT32_DISPATCH_RESPONSE_BYTES,
};
pub use mount_service_loop::{
    Fat32MountServiceLoop, Fat32MountServiceLoopError, Fat32MountServiceSyscalls,
    ReceivedFat32MountEnvelope,
};
pub use lookup_service_loop::{
    Fat32LookupServiceLoop, Fat32LookupServiceLoopError, Fat32LookupServiceSyscalls,
    ReceivedFat32LookupEnvelope,
};
pub use open_service_loop::{
    Fat32OpenServiceLoop, Fat32OpenServiceLoopError, Fat32OpenServiceSyscalls,
    ReceivedFat32OpenEnvelope,
};
pub use read_service_loop::{
    Fat32ReadServiceLoop, Fat32ReadServiceLoopError, Fat32ReadServiceSyscalls,
    ReceivedFat32ReadEnvelope,
};
pub use unmount_service_loop::{
    Fat32UnmountServiceLoop, Fat32UnmountServiceLoopError, Fat32UnmountServiceSyscalls,
    ReceivedFat32UnmountEnvelope,
};
pub use userspace_syscall_adapter::{
    Fat32BlockReadUserspaceTransport, Fat32DispatchUserspaceSyscalls, Fat32LookupUserspaceSyscalls,
    Fat32MountUserspaceSyscalls, Fat32OpenUserspaceSyscalls, Fat32RawSyscall,
    Fat32ReadUserspaceSyscalls, Fat32SyscallFrame, Fat32UnmountUserspaceSyscalls,
    Fat32UserspaceSyscallError, Fat32UserspaceSyscalls,
};

pub const FAT32_BOOT_SECTOR_BYTES: usize = 512;
pub const FAT32_MINIMUM_CLUSTERS: u32 = 65_525;
pub const FAT32_MAXIMUM_CLUSTERS: u32 = 0x0fff_fff4;

pub struct Fat32Provider;

impl FilesystemTransport for Fat32Provider {
    fn probe(
        &mut self,
        request: &[u8; PROBE_REQUEST_BYTES],
        memory: &mut [u8],
    ) -> Result<[u8; PROBE_RESPONSE_BYTES], ProtocolError> {
        let request = decode_probe_request(request, memory.len() as u64)?;
        if request.header.length() < FAT32_BOOT_SECTOR_BYTES as u64 {
            return Ok(encode_probe_response(Err(ProbeError::InvalidRequest)));
        }
        let start =
            usize::try_from(request.header.offset()).map_err(|_| ProtocolError::InvalidRequest)?;
        let end = start
            .checked_add(FAT32_BOOT_SECTOR_BYTES)
            .ok_or(ProtocolError::InvalidRequest)?;
        let mut sector = [0; FAT32_BOOT_SECTOR_BYTES];
        sector.copy_from_slice(
            memory
                .get(start..end)
                .ok_or(ProtocolError::InvalidRequest)?,
        );
        let result = parse_fat32_boot_sector(&sector)
            .map(|_| 100)
            .map_err(|_| ProbeError::UnsupportedFilesystem);
        sector.fill(0);
        Ok(encode_probe_response(result))
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Fat32Geometry {
    pub bytes_per_sector: u16,
    pub sectors_per_cluster: u8,
    pub reserved_sectors: u16,
    pub fat_count: u8,
    pub sectors_per_fat: u32,
    pub mirroring_enabled: bool,
    pub active_fat: u8,
    pub total_sectors: u32,
    pub data_start_sector: u32,
    pub data_sectors: u32,
    pub cluster_count: u32,
    pub root_cluster: u32,
    pub fs_info_sector: Option<u16>,
    pub backup_boot_sector: Option<u16>,
    pub volume_id: u32,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Fat32MountError {
    AlreadyMounted,
    Capacity,
    GenerationExhausted,
    CompletionExhausted,
    StaleMount,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Fat32Unmounted {
    pub serial: u64,
    pub root: OpaqueHandle,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct Fat32Mount {
    registered_medium: Option<mrml_interface_storage_block_provider_v1::BlockProviderDevice>,
    volume: OpaqueHandle,
    generation: u64,
    root: OpaqueHandle,
    geometry: Fat32Geometry,
}

pub struct Fat32MountTable<const N: usize> {
    mounts: [Option<Fat32Mount>; N],
    next_mount_generation: Option<u64>,
    next_root_generation: Option<u32>,
    next_completion_serial: Option<u64>,
    mount_limit: u64,
    root_limit: u32,
}

impl<const N: usize> Fat32MountTable<N> {
    pub const fn new() -> Self {
        Self {
            mounts: [None; N],
            next_mount_generation: Some(1),
            next_root_generation: Some(1),
            next_completion_serial: Some(1),
            mount_limit: u64::MAX,
            root_limit: u32::MAX,
        }
    }

    pub fn mount(
        &mut self,
        volume: OpaqueHandle,
        geometry: Fat32Geometry,
    ) -> Result<MountResponse, Fat32MountError> {
        self.mount_with_medium(volume, geometry, None)
    }

    fn mount_with_medium(
        &mut self,
        volume: OpaqueHandle,
        geometry: Fat32Geometry,
        registered_medium: Option<mrml_interface_storage_block_provider_v1::BlockProviderDevice>,
    ) -> Result<MountResponse, Fat32MountError> {
        if self
            .mounts
            .iter()
            .flatten()
            .any(|mount| mount.volume == volume)
        {
            return Err(Fat32MountError::AlreadyMounted);
        }
        let slot = self
            .mounts
            .iter()
            .position(Option::is_none)
            .ok_or(Fat32MountError::Capacity)?;
        let generation = self
            .next_mount_generation
            .ok_or(Fat32MountError::GenerationExhausted)?;
        let root_generation = self
            .next_root_generation
            .ok_or(Fat32MountError::GenerationExhausted)?;
        let root_index = u32::try_from(slot).map_err(|_| Fat32MountError::Capacity)?;
        let root = OpaqueHandle::new(root_index, root_generation)
            .ok_or(Fat32MountError::GenerationExhausted)?;
        self.next_mount_generation = generation
            .checked_add(1)
            .filter(|value| *value <= self.mount_limit);
        self.next_root_generation = root_generation
            .checked_add(1)
            .filter(|value| *value <= self.root_limit);
        self.mounts[slot] = Some(Fat32Mount {
            registered_medium,
            volume,
            generation,
            root,
            geometry,
        });
        Ok(MountResponse { generation, root })
    }

    pub fn geometry(
        &self,
        volume: OpaqueHandle,
        generation: u64,
        root: OpaqueHandle,
    ) -> Result<Fat32Geometry, Fat32MountError> {
        self.mounted(volume, generation, root).map(|mount| mount.geometry)
    }

    fn mounted(&self, volume: OpaqueHandle, generation: u64, root: OpaqueHandle)
        -> Result<&Fat32Mount, Fat32MountError>
    {
        self.mounts.get(root.index() as usize)
            .and_then(Option::as_ref)
            .filter(|mount| mount.volume == volume && mount.generation == generation && mount.root == root)
            .ok_or(Fat32MountError::StaleMount)
    }

    fn mounted_open(
        &self,
        slots: &[Fat32OpenSlot],
        volume: OpaqueHandle,
        generation: u64,
        handle: OpaqueHandle,
    ) -> Result<(Fat32OpenRecord, &Fat32Mount), Fat32OpenError> {
        let slot = usize::try_from(handle.index()).map_err(|_| Fat32OpenError::StaleHandle)?;
        let state = slots.get(slot).ok_or(Fat32OpenError::StaleHandle)?;
        let record = state
            .record
            .filter(|record| {
                state.generation == handle.generation()
                    && !state.reserved
                    && !state.retired
                    && record.volume == volume
                    && record.mount_generation == generation
            })
            .ok_or(Fat32OpenError::StaleHandle)?;
        let mount = self.mounted(record.volume, record.mount_generation, record.root)
            .map_err(|error| Fat32OpenError::Identity(Fat32ObjectIdentityError::Lifecycle(error)))?;
        Ok((record, mount))
    }

    fn mount_slot(&self, volume: OpaqueHandle, generation: u64) -> Result<usize, Fat32MountError> {
        self.mounts
            .iter()
            .position(|mount| {
                mount.is_some_and(|mount| mount.volume == volume && mount.generation == generation)
            })
            .ok_or(Fat32MountError::StaleMount)
    }

    pub fn unmount(
        &mut self,
        volume: OpaqueHandle,
        generation: u64,
    ) -> Result<Fat32Unmounted, Fat32MountError> {
        let slot = self.mount_slot(volume, generation)?;
        let serial = self
            .next_completion_serial
            .ok_or(Fat32MountError::CompletionExhausted)?;
        let root = self.mounts[slot]
            .take()
            .ok_or(Fat32MountError::StaleMount)?
            .root;
        self.next_completion_serial = serial.checked_add(1);
        Ok(Fat32Unmounted { serial, root })
    }

    #[cfg(test)]
    const fn with_next_generations(mount: u64, root: u32, completion: u64) -> Self {
        Self {
            mounts: [None; N],
            next_mount_generation: Some(mount),
            next_root_generation: Some(root),
            next_completion_serial: Some(completion),
            mount_limit: u64::MAX,
            root_limit: u32::MAX,
        }
    }
}

impl<const N: usize> Default for Fat32MountTable<N> {
    fn default() -> Self {
        Self::new()
    }
}

/// Trusted exact-volume source for FAT32 mount admission.
///
/// # Safety
///
/// An implementation must read sector zero only from the block volume identified
/// by the exact opaque handle supplied to `read_boot_sector`. Success must fill
/// the complete destination from that same live volume generation.
pub unsafe trait Fat32MountBackend {
    type Error;

    fn read_boot_sector(
        &mut self,
        volume: OpaqueHandle,
        output: &mut [u8; FAT32_BOOT_SECTOR_BYTES],
    ) -> Result<(), Self::Error>;
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Fat32BlockBinding {
    volume: OpaqueHandle,
    session: BlockOpaqueHandle,
    logical_block_bytes: u32,
}

impl Fat32BlockBinding {
    /// Creates a cross-service binding after the runtime has proven that the
    /// block session is the exact storage backing for `volume`.
    ///
    /// # Safety
    ///
    /// The caller must hold the authoritative runtime association between these
    /// two live generations. Matching numeric fields, names, or media labels is
    /// insufficient.
    pub unsafe fn new(
        volume: OpaqueHandle,
        session: BlockOpaqueHandle,
        logical_block_bytes: u32,
    ) -> Option<Self> {
        if logical_block_bytes < FAT32_BOOT_SECTOR_BYTES as u32
            || logical_block_bytes > 65_536
            || !logical_block_bytes.is_power_of_two()
        {
            return None;
        }
        Some(Self {
            volume,
            session,
            logical_block_bytes,
        })
    }

    pub const fn volume(self) -> OpaqueHandle {
        self.volume
    }

    pub const fn session(self) -> BlockOpaqueHandle {
        self.session
    }

    pub const fn logical_block_bytes(self) -> u32 {
        self.logical_block_bytes
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Fat32BlockMountError {
    VolumeMismatch,
    InvalidScratch,
    InvalidRange,
    Protocol(BlockProtocolError),
    Read(BlockReadError),
    ShortRead,
}

pub struct Fat32BlockMountBackend<'a, T> {
    binding: Fat32BlockBinding,
    transport: T,
    scratch: &'a mut [u8],
}

impl<'a, T> Fat32BlockMountBackend<'a, T> {
    pub fn new(
        binding: Fat32BlockBinding,
        transport: T,
        scratch: &'a mut [u8],
    ) -> Result<Self, Fat32BlockMountError> {
        if scratch.len() != binding.logical_block_bytes as usize {
            scratch.fill(0);
            return Err(Fat32BlockMountError::InvalidScratch);
        }
        scratch.fill(0);
        Ok(Self {
            binding,
            transport,
            scratch,
        })
    }

    pub fn into_transport(self) -> T {
        self.transport
    }
}

impl<T: BlockProviderReadTransport> Fat32BlockMountBackend<'_, T> {
    pub fn read_volume_bytes(
        &mut self,
        volume: OpaqueHandle,
        offset: u64,
        output: &mut [u8],
    ) -> Result<(), Fat32BlockMountError> {
        output.fill(0);
        if volume != self.binding.volume {
            return Err(Fat32BlockMountError::VolumeMismatch);
        }
        let length = u64::try_from(output.len()).map_err(|_| Fat32BlockMountError::InvalidRange)?;
        offset
            .checked_add(length)
            .ok_or(Fat32BlockMountError::InvalidRange)?;
        let logical_block_bytes = u64::from(self.binding.logical_block_bytes);
        let mut completed = 0_u64;
        let result = (|| {
            while completed < length {
                let absolute = offset
                    .checked_add(completed)
                    .ok_or(Fat32BlockMountError::InvalidRange)?;
                let lba = absolute / logical_block_bytes;
                let within = absolute % logical_block_bytes;
                let remaining = length - completed;
                let copied = remaining.min(logical_block_bytes - within);
                self.scratch.fill(0);
                let view = BlockBorrowedWriteView::within(
                    0,
                    logical_block_bytes,
                    logical_block_bytes,
                )
                .ok_or(Fat32BlockMountError::InvalidScratch)?;
                let request = encode_block_read_request(self.binding.session, lba, 1, view)
                    .map_err(Fat32BlockMountError::Protocol)?;
                let response = self
                    .transport
                    .read(&request, self.scratch)
                    .map_err(Fat32BlockMountError::Protocol)?;
                let transferred = decode_block_read_response(&response, logical_block_bytes)
                    .map_err(Fat32BlockMountError::Protocol)?
                    .map_err(Fat32BlockMountError::Read)?;
                if transferred != logical_block_bytes {
                    return Err(Fat32BlockMountError::ShortRead);
                }
                let source_start = usize::try_from(within)
                    .map_err(|_| Fat32BlockMountError::InvalidRange)?;
                let source_end = usize::try_from(within + copied)
                    .map_err(|_| Fat32BlockMountError::InvalidRange)?;
                let destination_start = usize::try_from(completed)
                    .map_err(|_| Fat32BlockMountError::InvalidRange)?;
                let destination_end = usize::try_from(completed + copied)
                    .map_err(|_| Fat32BlockMountError::InvalidRange)?;
                output[destination_start..destination_end]
                    .copy_from_slice(&self.scratch[source_start..source_end]);
                completed = completed
                    .checked_add(copied)
                    .ok_or(Fat32BlockMountError::InvalidRange)?;
            }
            Ok(())
        })();
        self.scratch.fill(0);
        if result.is_err() {
            output.fill(0);
        }
        result
    }
}

unsafe impl<T: BlockProviderReadTransport> Fat32MountBackend for Fat32BlockMountBackend<'_, T> {
    type Error = Fat32BlockMountError;

    fn read_boot_sector(
        &mut self,
        volume: OpaqueHandle,
        output: &mut [u8; FAT32_BOOT_SECTOR_BYTES],
    ) -> Result<(), Self::Error> {
        self.read_volume_bytes(volume, 0, output)
    }
}

pub struct Fat32BlockFilesystemReader<'a, 'b, T> {
    volume: OpaqueHandle,
    geometry: Fat32Geometry,
    backend: &'a mut Fat32BlockMountBackend<'b, T>,
}

impl<'a, 'b, T> Fat32BlockFilesystemReader<'a, 'b, T> {
    pub const fn new(
        volume: OpaqueHandle,
        geometry: Fat32Geometry,
        backend: &'a mut Fat32BlockMountBackend<'b, T>,
    ) -> Self {
        Self {
            volume,
            geometry,
            backend,
        }
    }
}

impl<T: BlockProviderReadTransport> Fat32EntryReader for Fat32BlockFilesystemReader<'_, '_, T> {
    fn read_entry(&mut self, fat_index: u8, cluster: u32) -> Result<u32, ()> {
        if fat_index >= self.geometry.fat_count
            || cluster > self.geometry.cluster_count.checked_add(1).ok_or(())?
        {
            return Err(());
        }
        let bytes_per_sector = u64::from(self.geometry.bytes_per_sector);
        let fat_start = u64::from(self.geometry.reserved_sectors)
            .checked_add(
                u64::from(fat_index)
                    .checked_mul(u64::from(self.geometry.sectors_per_fat))
                    .ok_or(())?,
            )
            .and_then(|sector| sector.checked_mul(bytes_per_sector))
            .ok_or(())?;
        let offset = fat_start
            .checked_add(u64::from(cluster).checked_mul(4).ok_or(())?)
            .ok_or(())?;
        let mut bytes = [0; 4];
        let result = self
            .backend
            .read_volume_bytes(self.volume, offset, &mut bytes)
            .map_err(|_| ())
            .map(|()| u32::from_le_bytes(bytes));
        bytes.fill(0);
        result
    }
}

impl<T: BlockProviderReadTransport> Fat32ClusterReader for Fat32BlockFilesystemReader<'_, '_, T> {
    fn read_cluster(&mut self, cluster: u32, destination: &mut [u8]) -> Result<(), ()> {
        let last_cluster = self.geometry.cluster_count.checked_add(1).ok_or(())?;
        let cluster_bytes = usize::from(self.geometry.bytes_per_sector)
            .checked_mul(usize::from(self.geometry.sectors_per_cluster))
            .ok_or(())?;
        if !(2..=last_cluster).contains(&cluster) || destination.len() != cluster_bytes {
            destination.fill(0);
            return Err(());
        }
        let relative_sector = u64::from(cluster - 2)
            .checked_mul(u64::from(self.geometry.sectors_per_cluster))
            .ok_or(())?;
        let sector = u64::from(self.geometry.data_start_sector)
            .checked_add(relative_sector)
            .ok_or(())?;
        let offset = sector
            .checked_mul(u64::from(self.geometry.bytes_per_sector))
            .ok_or(())?;
        self.backend
            .read_volume_bytes(self.volume, offset, destination)
            .map_err(|_| ())
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Fat32MountAdmissionError<E> {
    Backend(E),
    InvalidFilesystem(Fat32Error),
    Lifecycle(Fat32MountError),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct Fat32ObjectRecord {
    volume: OpaqueHandle,
    mount_generation: u64,
    root: OpaqueHandle,
    object: u64,
    entry: Fat32ShortDirectoryEntry,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Fat32ObjectIdentityError {
    Lifecycle(Fat32MountError),
    InvalidEntry,
    Capacity,
    GenerationExhausted,
    StaleObject,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Fat32RootLookupError {
    Lookup(Fat32Error),
    Identity(Fat32ObjectIdentityError),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct Fat32OpenRecord {
    volume: OpaqueHandle,
    mount_generation: u64,
    root: OpaqueHandle,
    object: u64,
    entry: Fat32ShortDirectoryEntry,
}

#[derive(Clone, Copy)]
struct Fat32OpenSlot {
    generation: u32,
    generation_limit: u32,
    record: Option<Fat32OpenRecord>,
    reserved: bool,
    retired: bool,
}

impl Fat32OpenSlot {
    const EMPTY: Self = Self {
        generation: 1,
        generation_limit: u32::MAX,
        record: None,
        reserved: false,
        retired: false,
    };

    fn retire(&mut self) {
        self.record = None;
        self.reserved = false;
        if let Some(next) = self.generation.checked_add(1).filter(|value| *value <= self.generation_limit) {
            self.generation = next;
        } else {
            self.retired = true;
        }
    }
}

#[derive(Debug, Eq, PartialEq)]
pub struct Fat32OpenReservation {
    slot: u32,
    generation: u32,
    record: Fat32OpenRecord,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Fat32OpenError {
    Identity(Fat32ObjectIdentityError),
    Capacity,
    InvalidReservation,
    StaleHandle,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Fat32OpenReadError {
    Open(Fat32OpenError),
    Filesystem(Fat32Error),
}

pub struct Fat32MountedProvider<B, const N: usize, const O: usize = 64> {
    backend: B,
    mounts: Fat32MountTable<N>,
    objects: [Option<Fat32ObjectRecord>; O],
    next_object: Option<u64>,
    object_limit: u64,
    open: [Fat32OpenSlot; O],
}

impl<B, const N: usize, const O: usize> Fat32MountedProvider<B, N, O> {
    pub const fn new(backend: B) -> Self {
        Self {
            backend,
            mounts: Fat32MountTable::new(),
            objects: [None; O],
            next_object: Some(1),
            object_limit: u64::MAX,
            open: [Fat32OpenSlot::EMPTY; O],
        }
    }

    /// Binds native filesystem identities to an exact launch generation.
    /// A supervisor must never reuse this generation for the same route.
    /// The 32-bit root/file wire generations reserve 16 bits for each lease;
    /// constructions beyond that range, or exhausted counters, fail closed.
    pub fn for_provider_generation(backend: B, provider: u64) -> Option<Self> {
        let provider = u16::try_from(provider)
            .ok()
            .filter(|provider| *provider != 0)?;
        let narrow = u32::from(provider) << 16;
        let wide = u64::from(provider) << 32;
        let mut provider = Self::new(backend);
        provider.mounts.next_mount_generation = Some(wide | 1);
        provider.mounts.next_root_generation = Some(narrow | 1);
        provider.mounts.next_completion_serial = Some(wide | 1);
        provider.mounts.mount_limit = wide | u64::from(u32::MAX);
        provider.mounts.root_limit = narrow | u32::from(u16::MAX);
        provider.next_object = Some(wide | 1);
        provider.object_limit = provider.mounts.mount_limit;
        provider.open.fill(Fat32OpenSlot {
            generation: narrow | 1,
            generation_limit: provider.mounts.root_limit,
            ..Fat32OpenSlot::EMPTY
        });
        Some(provider)
    }

    pub fn into_backend(self) -> B {
        self.backend
    }

    pub fn backend_mut(&mut self) -> &mut B {
        // A caller can replace the entire backend through this borrow. Any
        // allocation inspection must first establish a new registered mount.
        for mount in self.mounts.mounts.iter_mut().flatten() {
            mount.registered_medium = None;
        }
        &mut self.backend
    }

    pub fn geometry(
        &self,
        volume: OpaqueHandle,
        generation: u64,
        root: OpaqueHandle,
    ) -> Result<Fat32Geometry, Fat32MountError> {
        self.mounts.geometry(volume, generation, root)
    }

    pub fn unmount(
        &mut self,
        volume: OpaqueHandle,
        generation: u64,
    ) -> Result<Fat32Unmounted, Fat32MountError> {
        let completion = self.mounts.unmount(volume, generation)?;
        for object in &mut self.objects {
            if object.is_some_and(|object| {
                object.volume == volume && object.mount_generation == generation
            }) {
                *object = None;
            }
        }
        for slot in &mut self.open {
            if slot.record.is_some_and(|record| {
                record.volume == volume && record.mount_generation == generation
            }) {
                slot.retire();
            }
        }
        Ok(completion)
    }

    pub fn identify_root_entry(
        &mut self,
        volume: OpaqueHandle,
        generation: u64,
        root: OpaqueHandle,
        entry: Fat32ShortDirectoryEntry,
    ) -> Result<u64, Fat32ObjectIdentityError> {
        self.mounts
            .geometry(volume, generation, root)
            .map_err(Fat32ObjectIdentityError::Lifecycle)?;
        if entry.is_volume_label() {
            return Err(Fat32ObjectIdentityError::InvalidEntry);
        }
        if let Some(existing) = self.objects.iter().flatten().find(|object| {
            object.volume == volume
                && object.mount_generation == generation
                && object.root == root
                && object.entry == entry
        }) {
            return Ok(existing.object);
        }
        let slot = self
            .objects
            .iter()
            .position(Option::is_none)
            .ok_or(Fat32ObjectIdentityError::Capacity)?;
        let object = self
            .next_object
            .ok_or(Fat32ObjectIdentityError::GenerationExhausted)?;
        self.next_object = object
            .checked_add(1)
            .filter(|value| *value <= self.object_limit);
        self.objects[slot] = Some(Fat32ObjectRecord {
            volume,
            mount_generation: generation,
            root,
            object,
            entry,
        });
        Ok(object)
    }

    pub fn root_entry(
        &self,
        volume: OpaqueHandle,
        generation: u64,
        root: OpaqueHandle,
        object: u64,
    ) -> Result<Fat32ShortDirectoryEntry, Fat32ObjectIdentityError> {
        if object == 0 {
            return Err(Fat32ObjectIdentityError::StaleObject);
        }
        self.mounts
            .geometry(volume, generation, root)
            .map_err(Fat32ObjectIdentityError::Lifecycle)?;
        self.objects
            .iter()
            .flatten()
            .find(|record| {
                record.volume == volume
                    && record.mount_generation == generation
                    && record.root == root
                    && record.object == object
            })
            .map(|record| record.entry)
            .ok_or(Fat32ObjectIdentityError::StaleObject)
    }

    pub fn lookup_root_entry<const E: usize>(
        &mut self,
        volume: OpaqueHandle,
        generation: u64,
        root: OpaqueHandle,
        directory: &Fat32DirectoryBatch<E>,
        name: &[u16],
    ) -> Result<u64, Fat32RootLookupError> {
        let entry = lookup_fat32_directory_entry(directory, name)
            .map_err(Fat32RootLookupError::Lookup)?;
        self.identify_root_entry(volume, generation, root, entry)
            .map_err(Fat32RootLookupError::Identity)
    }

    pub fn reserve_open(
        &mut self,
        volume: OpaqueHandle,
        generation: u64,
        root: OpaqueHandle,
        object: u64,
    ) -> Result<Fat32OpenReservation, Fat32OpenError> {
        let entry = self
            .root_entry(volume, generation, root, object)
            .map_err(Fat32OpenError::Identity)?;
        let (slot, state) = self
            .open
            .iter_mut()
            .enumerate()
            .find(|(_, state)| state.record.is_none() && !state.reserved && !state.retired)
            .ok_or(Fat32OpenError::Capacity)?;
        let slot = u32::try_from(slot).map_err(|_| Fat32OpenError::Capacity)?;
        let record = Fat32OpenRecord {
            volume,
            mount_generation: generation,
            root,
            object,
            entry,
        };
        state.record = Some(record);
        state.reserved = true;
        Ok(Fat32OpenReservation {
            slot,
            generation: state.generation,
            record,
        })
    }

    pub fn activate_open(
        &mut self,
        reservation: Fat32OpenReservation,
    ) -> Result<OpaqueHandle, Fat32OpenError> {
        let slot =
            usize::try_from(reservation.slot).map_err(|_| Fat32OpenError::InvalidReservation)?;
        let state = self
            .open
            .get_mut(slot)
            .ok_or(Fat32OpenError::InvalidReservation)?;
        if state.generation != reservation.generation
            || state.record != Some(reservation.record)
            || !state.reserved
            || state.retired
        {
            return Err(Fat32OpenError::InvalidReservation);
        }
        state.reserved = false;
        OpaqueHandle::new(reservation.slot, reservation.generation)
            .ok_or(Fat32OpenError::InvalidReservation)
    }

    pub fn cancel_open(&mut self, reservation: Fat32OpenReservation) -> Result<(), Fat32OpenError> {
        let slot =
            usize::try_from(reservation.slot).map_err(|_| Fat32OpenError::InvalidReservation)?;
        let state = self
            .open
            .get_mut(slot)
            .ok_or(Fat32OpenError::InvalidReservation)?;
        if state.generation != reservation.generation
            || state.record != Some(reservation.record)
            || !state.reserved
            || state.retired
        {
            return Err(Fat32OpenError::InvalidReservation);
        }
        state.retire();
        Ok(())
    }

    pub fn close_open(&mut self, handle: OpaqueHandle) -> Result<(), Fat32OpenError> {
        let slot = usize::try_from(handle.index()).map_err(|_| Fat32OpenError::StaleHandle)?;
        let state = self.open.get_mut(slot).ok_or(Fat32OpenError::StaleHandle)?;
        if state.generation != handle.generation()
            || state.record.is_none()
            || state.reserved
            || state.retired
        {
            return Err(Fat32OpenError::StaleHandle);
        }
        state.retire();
        Ok(())
    }

    pub fn open_entry(
        &self,
        volume: OpaqueHandle,
        generation: u64,
        handle: OpaqueHandle,
    ) -> Result<Fat32ShortDirectoryEntry, Fat32OpenError> {
        self.open_record(volume, generation, handle)
            .map(|record| record.entry)
    }

    fn open_record(
        &self,
        volume: OpaqueHandle,
        generation: u64,
        handle: OpaqueHandle,
    ) -> Result<Fat32OpenRecord, Fat32OpenError> {
        self.mounts.mounted_open(&self.open, volume, generation, handle)
            .map(|(record, _)| record)
    }

    #[cfg(test)]
    fn set_next_object_for_test(&mut self, next: u64) {
        self.next_object = Some(next);
    }

    #[cfg(test)]
    fn set_open_generation_for_test(&mut self, slot: usize, generation: u32) {
        self.open[slot].generation = generation;
    }
}

impl<B: Fat32MountBackend, const N: usize, const O: usize> Fat32MountedProvider<B, N, O> {
    pub fn mount(
        &mut self,
        volume: OpaqueHandle,
    ) -> Result<MountResponse, Fat32MountAdmissionError<B::Error>> {
        let geometry = self.read_mount_geometry(volume)?;
        self.mounts
            .mount(volume, geometry)
            .map_err(Fat32MountAdmissionError::Lifecycle)
    }

    fn read_mount_geometry(
        &mut self,
        volume: OpaqueHandle,
    ) -> Result<Fat32Geometry, Fat32MountAdmissionError<B::Error>> {
        let mut sector = [0; FAT32_BOOT_SECTOR_BYTES];
        if let Err(error) = self.backend.read_boot_sector(volume, &mut sector) {
            sector.fill(0);
            return Err(Fat32MountAdmissionError::Backend(error));
        }
        let parsed = parse_fat32_boot_sector(&sector);
        sector.fill(0);
        parsed.map_err(Fat32MountAdmissionError::InvalidFilesystem)
    }
}

impl<T: BlockProviderReadTransport, const N: usize, const O: usize>
    Fat32MountedProvider<Fat32BlockMountBackend<'_, T>, N, O>
{
    pub fn read_open_file<const C: usize>(
        &mut self,
        volume: OpaqueHandle,
        generation: u64,
        handle: OpaqueHandle,
        offset: u64,
        output: &mut [u8],
        staging: &mut [u8],
        cluster_scratch: &mut [u8],
    ) -> Result<(), Fat32OpenReadError> {
        cluster_scratch.fill(0);
        let record = self
            .open_record(volume, generation, handle)
            .map_err(Fat32OpenReadError::Open)?;
        let geometry = self
            .mounts
            .geometry(record.volume, record.mount_generation, record.root)
            .map_err(|error| {
                Fat32OpenReadError::Open(Fat32OpenError::Identity(
                    Fat32ObjectIdentityError::Lifecycle(error),
                ))
            })?;
        let cluster_scratch = exact_cluster_workspace(geometry, cluster_scratch).ok_or(
            Fat32OpenReadError::Filesystem(Fat32Error::InvalidReadBuffers),
        )?;
        let offset = u32::try_from(offset)
            .map_err(|_| Fat32OpenReadError::Filesystem(Fat32Error::InvalidFileRange))?;
        let mut reader = Fat32BlockFilesystemReader::new(volume, geometry, &mut self.backend);
        let chain = if record.entry.file_size == 0 {
            None
        } else {
            Some(
                read_fat32_cluster_chain::<C, _>(
                    geometry,
                    record.entry.first_cluster,
                    &mut reader,
                )
                .map_err(Fat32OpenReadError::Filesystem)?,
            )
        };
        read_fat32_file_range(
            geometry,
            record.entry,
            chain.as_ref(),
            offset,
            output,
            staging,
            cluster_scratch,
            &mut reader,
        )
        .map_err(Fat32OpenReadError::Filesystem)
    }
}

impl<T: BlockProviderReadTransport, const N: usize, const O: usize> FilesystemMountTransport
    for Fat32MountedProvider<Fat32BlockMountBackend<'_, T>, N, O>
{
    fn mount(
        &mut self,
        request: &[u8; MOUNT_REQUEST_BYTES],
        memory: &mut [u8],
    ) -> Result<[u8; MOUNT_RESPONSE_BYTES], ProtocolError> {
        let request = decode_mount_request(request, memory.len() as u64)?;
        if request.options.length() != 0 {
            return Ok(encode_mount_response(Err(MountError::InvalidRequest)));
        }
        let result = Fat32MountedProvider::mount(self, request.volume).map_err(|error| match error {
            Fat32MountAdmissionError::Backend(Fat32BlockMountError::VolumeMismatch)
            | Fat32MountAdmissionError::Backend(Fat32BlockMountError::Read(
                BlockReadError::StaleObject,
            )) => MountError::StaleObject,
            Fat32MountAdmissionError::Backend(_)
            | Fat32MountAdmissionError::InvalidFilesystem(_)
            | Fat32MountAdmissionError::Lifecycle(Fat32MountError::Capacity)
            | Fat32MountAdmissionError::Lifecycle(Fat32MountError::GenerationExhausted)
            | Fat32MountAdmissionError::Lifecycle(Fat32MountError::CompletionExhausted) => {
                MountError::InconsistentFilesystem
            }
            Fat32MountAdmissionError::Lifecycle(Fat32MountError::AlreadyMounted)
            | Fat32MountAdmissionError::Lifecycle(Fat32MountError::StaleMount) => {
                MountError::InvalidRequest
            }
        });
        Ok(encode_mount_response(result))
    }
}

impl<B, const N: usize, const O: usize> FilesystemOpenTransport
    for Fat32MountedProvider<B, N, O>
{
    fn open(
        &mut self,
        request: &[u8; OPEN_REQUEST_BYTES],
    ) -> Result<[u8; OPEN_RESPONSE_BYTES], ProtocolError> {
        let request = decode_open_request(request)?;
        let result = self
            .reserve_open(
                request.volume,
                request.generation,
                request.directory,
                request.object,
            )
            .and_then(|reservation| self.activate_open(reservation))
            .map_err(|error| match error {
                Fat32OpenError::Identity(Fat32ObjectIdentityError::Lifecycle(_))
                | Fat32OpenError::Identity(Fat32ObjectIdentityError::StaleObject)
                | Fat32OpenError::StaleHandle => OpenError::StaleObject,
                Fat32OpenError::Capacity => OpenError::Capacity,
                Fat32OpenError::Identity(_)
                | Fat32OpenError::InvalidReservation => OpenError::InvalidRequest,
            });
        Ok(encode_open_response(result))
    }
}

impl<B, const N: usize, const O: usize> FilesystemUnmountTransport
    for Fat32MountedProvider<B, N, O>
{
    fn unmount(
        &mut self,
        request: &[u8; UNMOUNT_REQUEST_BYTES],
    ) -> Result<[u8; UNMOUNT_RESPONSE_BYTES], ProtocolError> {
        let request = decode_unmount_request(request)?;
        let result = Fat32MountedProvider::unmount(self, request.volume, request.generation)
            .map(|completion| completion.serial)
            .map_err(|error| match error {
                Fat32MountError::StaleMount => UnmountError::StaleObject,
                Fat32MountError::CompletionExhausted => UnmountError::IoFailure,
                Fat32MountError::AlreadyMounted
                | Fat32MountError::Capacity
                | Fat32MountError::GenerationExhausted => UnmountError::IoFailure,
            });
        Ok(encode_unmount_response(result))
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Fat32FsInfo {
    pub free_cluster_count: Option<u32>,
    pub next_free_cluster: Option<u32>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Fat32Error {
    InvalidJump,
    InvalidSignature,
    InvalidSectorSize,
    InvalidClusterSize,
    InvalidReservedArea,
    InvalidFatCount,
    InvalidFatSelection,
    NotFat32,
    UnsupportedVersion,
    InvalidExtent,
    InvalidRootCluster,
    FatTooSmall,
    MissingFsInfo,
    WrongFsInfoSector,
    InvalidFsInfoSignature,
    InvalidFsInfoHint,
    FatRead,
    MirroredFatMismatch,
    FreeClusterInChain,
    ReservedClusterInChain,
    BadCluster,
    ClusterCycle,
    ChainCapacity,
    InvalidDirectoryExtent,
    DirectoryCapacity,
    InvalidLongNameSequence,
    InvalidLongNameEncoding,
    InvalidDirectoryEntry,
    DirectoryAlreadyEnded,
    DirectoryRead,
    InvalidLookupName,
    LookupNotFound,
    AmbiguousLookup,
    InvalidFileEntry,
    InvalidFileRange,
    InvalidFileChain,
    InvalidReadBuffers,
    FileRead,
}

pub trait Fat32EntryReader {
    fn read_entry(&mut self, fat_index: u8, cluster: u32) -> Result<u32, ()>;
}

pub trait Fat32ClusterReader {
    fn read_cluster(&mut self, cluster: u32, destination: &mut [u8]) -> Result<(), ()>;
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Fat32ClusterChain<const N: usize> {
    clusters: [u32; N],
    length: usize,
}

impl<const N: usize> Fat32ClusterChain<N> {
    pub fn clusters(&self) -> &[u32] {
        &self.clusters[..self.length]
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Fat32ShortDirectoryEntry {
    pub short_name: [u8; 11],
    pub long_name: Option<Fat32LongName>,
    pub attributes: u8,
    pub first_cluster: u32,
    pub file_size: u32,
}

impl Fat32ShortDirectoryEntry {
    const EMPTY: Self = Self {
        short_name: [0; 11],
        long_name: None,
        attributes: 0,
        first_cluster: 0,
        file_size: 0,
    };

    pub fn is_directory(&self) -> bool {
        self.attributes & 0x10 != 0
    }

    pub fn is_volume_label(&self) -> bool {
        self.attributes & 0x08 != 0
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Fat32LongName {
    utf16: [u16; 255],
    length: u8,
}

impl Fat32LongName {
    pub fn utf16(&self) -> &[u16] {
        &self.utf16[..usize::from(self.length)]
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct PendingLongName {
    utf16: [u16; 260],
    slots: u8,
    next_ordinal: u8,
    checksum: u8,
    active: bool,
}

impl PendingLongName {
    const EMPTY: Self = Self {
        utf16: [0; 260],
        slots: 0,
        next_ordinal: 0,
        checksum: 0,
        active: false,
    };
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Fat32DirectoryBatch<const N: usize> {
    entries: [Fat32ShortDirectoryEntry; N],
    length: usize,
    pub end_of_directory: bool,
    pending_long_name: PendingLongName,
}

impl<const N: usize> Fat32DirectoryBatch<N> {
    pub const fn new() -> Self {
        Self {
            entries: [Fat32ShortDirectoryEntry::EMPTY; N],
            length: 0,
            end_of_directory: false,
            pending_long_name: PendingLongName::EMPTY,
        }
    }

    pub fn entries(&self) -> &[Fat32ShortDirectoryEntry] {
        &self.entries[..self.length]
    }
}

impl<const N: usize> Default for Fat32DirectoryBatch<N> {
    fn default() -> Self {
        Self::new()
    }
}

/// Resolves one bounded directory name to parsed FAT metadata. The returned
/// entry is data, not open authority. ASCII comparison follows FAT's
/// case-insensitive convention; non-ASCII UTF-16 units must match exactly until
/// a complete code-page/upcase policy is admitted.
pub fn lookup_fat32_directory_entry<const N: usize>(
    directory: &Fat32DirectoryBatch<N>,
    name: &[u16],
) -> Result<Fat32ShortDirectoryEntry, Fat32Error> {
    if name.is_empty() || name.len() > 255 || !valid_long_name(name) {
        return Err(Fat32Error::InvalidLookupName);
    }
    let mut matched = None;
    for entry in directory.entries() {
        if entry.is_volume_label() {
            continue;
        }
        let long_match = entry
            .long_name
            .map(|long_name| fat_name_eq(long_name.utf16(), name))
            .unwrap_or(false);
        if !long_match && !short_name_matches(&entry.short_name, name) {
            continue;
        }
        if matched.is_some() {
            return Err(Fat32Error::AmbiguousLookup);
        }
        matched = Some(*entry);
    }
    matched.ok_or(Fat32Error::LookupNotFound)
}

fn fat_name_eq(left: &[u16], right: &[u16]) -> bool {
    left.len() == right.len()
        && left
            .iter()
            .zip(right)
            .all(|(&left, &right)| ascii_fold(left) == ascii_fold(right))
}

const fn ascii_fold(unit: u16) -> u16 {
    if unit >= b'a' as u16 && unit <= b'z' as u16 {
        unit - (b'a' - b'A') as u16
    } else {
        unit
    }
}

fn short_name_matches(short_name: &[u8; 11], query: &[u16]) -> bool {
    let base_length = short_name[..8]
        .iter()
        .position(|&byte| byte == b' ')
        .unwrap_or(8);
    let extension_length = short_name[8..]
        .iter()
        .position(|&byte| byte == b' ')
        .unwrap_or(3);
    let expected_length = base_length
        + if extension_length == 0 {
            0
        } else {
            1 + extension_length
        };
    if query.len() != expected_length {
        return false;
    }
    for (index, &byte) in short_name[..base_length].iter().enumerate() {
        if ascii_fold(u16::from(byte)) != ascii_fold(query[index]) {
            return false;
        }
    }
    if extension_length == 0 {
        return true;
    }
    if query[base_length] != u16::from(b'.') {
        return false;
    }
    short_name[8..8 + extension_length]
        .iter()
        .zip(&query[base_length + 1..])
        .all(|(&byte, &unit)| ascii_fold(u16::from(byte)) == ascii_fold(unit))
}

pub fn parse_fat32_boot_sector(
    sector: &[u8; FAT32_BOOT_SECTOR_BYTES],
) -> Result<Fat32Geometry, Fat32Error> {
    if !matches!(sector[0], 0xe9) && !(sector[0] == 0xeb && sector[2] == 0x90) {
        return Err(Fat32Error::InvalidJump);
    }
    if sector[510..512] != [0x55, 0xaa] {
        return Err(Fat32Error::InvalidSignature);
    }
    let bytes_per_sector = read_u16(sector, 11);
    if !matches!(bytes_per_sector, 512 | 1024 | 2048 | 4096) {
        return Err(Fat32Error::InvalidSectorSize);
    }
    let sectors_per_cluster = sector[13];
    let cluster_bytes = u32::from(bytes_per_sector)
        .checked_mul(u32::from(sectors_per_cluster))
        .ok_or(Fat32Error::InvalidClusterSize)?;
    if sectors_per_cluster == 0
        || !sectors_per_cluster.is_power_of_two()
        || sectors_per_cluster > 128
        || cluster_bytes > 32 * 1024
    {
        return Err(Fat32Error::InvalidClusterSize);
    }
    let reserved_sectors = read_u16(sector, 14);
    if reserved_sectors == 0 {
        return Err(Fat32Error::InvalidReservedArea);
    }
    let fat_count = sector[16];
    if !(1..=2).contains(&fat_count) {
        return Err(Fat32Error::InvalidFatCount);
    }
    if read_u16(sector, 17) != 0 || read_u16(sector, 19) != 0 || read_u16(sector, 22) != 0 {
        return Err(Fat32Error::NotFat32);
    }
    let total_sectors = read_u32(sector, 32);
    let sectors_per_fat = read_u32(sector, 36);
    if total_sectors == 0 || sectors_per_fat == 0 {
        return Err(Fat32Error::NotFat32);
    }
    if read_u16(sector, 42) != 0 {
        return Err(Fat32Error::UnsupportedVersion);
    }
    let extended_flags = read_u16(sector, 40);
    if extended_flags & !0x008f != 0 {
        return Err(Fat32Error::InvalidFatSelection);
    }
    let mirroring_enabled = extended_flags & 0x0080 == 0;
    let selected = (extended_flags & 0x000f) as u8;
    let active_fat = if mirroring_enabled {
        if selected != 0 {
            return Err(Fat32Error::InvalidFatSelection);
        }
        0
    } else if selected < fat_count {
        selected
    } else {
        return Err(Fat32Error::InvalidFatSelection);
    };
    let root_cluster = read_u32(sector, 44);
    if !(2..=FAT32_MAXIMUM_CLUSTERS + 1).contains(&root_cluster) {
        return Err(Fat32Error::InvalidRootCluster);
    }
    let fs_info = optional_reserved_sector(read_u16(sector, 48), reserved_sectors)?;
    let backup_boot = optional_reserved_sector(read_u16(sector, 50), reserved_sectors)?;
    if fs_info.is_some() && fs_info == backup_boot {
        return Err(Fat32Error::InvalidReservedArea);
    }
    let all_fat_sectors = u32::from(fat_count)
        .checked_mul(sectors_per_fat)
        .ok_or(Fat32Error::InvalidExtent)?;
    let data_start_sector = u32::from(reserved_sectors)
        .checked_add(all_fat_sectors)
        .ok_or(Fat32Error::InvalidExtent)?;
    let data_sectors = total_sectors
        .checked_sub(data_start_sector)
        .ok_or(Fat32Error::InvalidExtent)?;
    let cluster_count = data_sectors / u32::from(sectors_per_cluster);
    if !(FAT32_MINIMUM_CLUSTERS..=FAT32_MAXIMUM_CLUSTERS).contains(&cluster_count) {
        return Err(Fat32Error::NotFat32);
    }
    if root_cluster
        >= cluster_count
            .checked_add(2)
            .ok_or(Fat32Error::InvalidExtent)?
    {
        return Err(Fat32Error::InvalidRootCluster);
    }
    let fat_entries = u64::from(sectors_per_fat)
        .checked_mul(u64::from(bytes_per_sector))
        .ok_or(Fat32Error::InvalidExtent)?
        / 4;
    if fat_entries < u64::from(cluster_count) + 2 {
        return Err(Fat32Error::FatTooSmall);
    }
    Ok(Fat32Geometry {
        bytes_per_sector,
        sectors_per_cluster,
        reserved_sectors,
        fat_count,
        sectors_per_fat,
        mirroring_enabled,
        active_fat,
        total_sectors,
        data_start_sector,
        data_sectors,
        cluster_count,
        root_cluster,
        fs_info_sector: fs_info,
        backup_boot_sector: backup_boot,
        volume_id: read_u32(sector, 67),
    })
}

pub fn read_fat32_cluster_chain<const N: usize, R: Fat32EntryReader>(
    geometry: Fat32Geometry,
    first_cluster: u32,
    reader: &mut R,
) -> Result<Fat32ClusterChain<N>, Fat32Error> {
    let last_cluster = geometry
        .cluster_count
        .checked_add(1)
        .ok_or(Fat32Error::InvalidExtent)?;
    if N == 0 || !(2..=last_cluster).contains(&first_cluster) {
        return Err(Fat32Error::InvalidRootCluster);
    }
    let mut clusters = [0; N];
    let mut length = 0;
    let mut current = first_cluster;
    loop {
        if clusters[..length].contains(&current) {
            return Err(Fat32Error::ClusterCycle);
        }
        if length == N {
            return Err(Fat32Error::ChainCapacity);
        }
        clusters[length] = current;
        length += 1;
        let entry = read_selected_entry(geometry, current, reader)? & 0x0fff_ffff;
        match entry {
            0 => return Err(Fat32Error::FreeClusterInChain),
            1 | 0x0fff_fff0..=0x0fff_fff6 => return Err(Fat32Error::ReservedClusterInChain),
            0x0fff_fff7 => return Err(Fat32Error::BadCluster),
            0x0fff_fff8..=0x0fff_ffff => return Ok(Fat32ClusterChain { clusters, length }),
            next if (2..=last_cluster).contains(&next) => current = next,
            _ => return Err(Fat32Error::ReservedClusterInChain),
        }
    }
}

pub fn read_fat32_file_range<const N: usize, R: Fat32ClusterReader>(
    geometry: Fat32Geometry,
    entry: Fat32ShortDirectoryEntry,
    chain: Option<&Fat32ClusterChain<N>>,
    offset: u32,
    output: &mut [u8],
    staging: &mut [u8],
    cluster_scratch: &mut [u8],
    reader: &mut R,
) -> Result<(), Fat32Error> {
    staging.fill(0);
    cluster_scratch.fill(0);
    let cluster_bytes = usize::from(geometry.bytes_per_sector)
        .checked_mul(usize::from(geometry.sectors_per_cluster))
        .ok_or(Fat32Error::InvalidReadBuffers)?;
    if entry.is_directory()
        || entry.is_volume_label()
        || cluster_bytes == 0
        || staging.len() != output.len()
        || cluster_scratch.len() != cluster_bytes
    {
        return Err(if entry.is_directory() || entry.is_volume_label() {
            Fat32Error::InvalidFileEntry
        } else {
            Fat32Error::InvalidReadBuffers
        });
    }

    let end = u64::from(offset)
        .checked_add(u64::try_from(output.len()).map_err(|_| Fat32Error::InvalidFileRange)?)
        .ok_or(Fat32Error::InvalidFileRange)?;
    if end > u64::from(entry.file_size) {
        return Err(Fat32Error::InvalidFileRange);
    }
    if entry.file_size == 0 {
        if entry.first_cluster != 0 || chain.is_some() || offset != 0 {
            return Err(Fat32Error::InvalidFileEntry);
        }
        return Ok(());
    }

    let chain = chain.ok_or(Fat32Error::InvalidFileChain)?;
    let expected_clusters =
        (u64::from(entry.file_size) + cluster_bytes as u64 - 1) / cluster_bytes as u64;
    if chain.length == 0
        || entry.first_cluster != chain.clusters[0]
        || u64::try_from(chain.length).map_err(|_| Fat32Error::InvalidFileChain)?
            != expected_clusters
    {
        return Err(Fat32Error::InvalidFileChain);
    }
    if output.is_empty() {
        return Ok(());
    }

    let result = read_fat32_file_range_into_staging(
        chain,
        offset as usize,
        staging,
        cluster_scratch,
        reader,
    );
    if let Err(error) = result {
        staging.fill(0);
        cluster_scratch.fill(0);
        return Err(error);
    }
    output.copy_from_slice(staging);
    staging.fill(0);
    cluster_scratch.fill(0);
    Ok(())
}

fn read_fat32_file_range_into_staging<const N: usize, R: Fat32ClusterReader>(
    chain: &Fat32ClusterChain<N>,
    offset: usize,
    staging: &mut [u8],
    cluster_scratch: &mut [u8],
    reader: &mut R,
) -> Result<(), Fat32Error> {
    let cluster_bytes = cluster_scratch.len();
    let mut cluster_index = offset / cluster_bytes;
    let mut within_cluster = offset % cluster_bytes;
    let mut copied = 0;
    while copied < staging.len() {
        let cluster = *chain
            .clusters
            .get(cluster_index)
            .ok_or(Fat32Error::InvalidFileChain)?;
        reader
            .read_cluster(cluster, cluster_scratch)
            .map_err(|()| Fat32Error::FileRead)?;
        let available = cluster_bytes - within_cluster;
        let take = core::cmp::min(available, staging.len() - copied);
        staging[copied..copied + take]
            .copy_from_slice(&cluster_scratch[within_cluster..within_cluster + take]);
        copied += take;
        cluster_index += 1;
        within_cluster = 0;
    }
    Ok(())
}

pub fn parse_fat32_short_directory<const N: usize>(
    geometry: Fat32Geometry,
    bytes: &[u8],
) -> Result<Fat32DirectoryBatch<N>, Fat32Error> {
    let mut directory = Fat32DirectoryBatch::new();
    append_fat32_short_directory(geometry, &mut directory, bytes)?;
    Ok(directory)
}

pub fn append_fat32_short_directory<const N: usize>(
    geometry: Fat32Geometry,
    directory: &mut Fat32DirectoryBatch<N>,
    bytes: &[u8],
) -> Result<(), Fat32Error> {
    let mut candidate = *directory;
    append_fat32_short_directory_inner(geometry, &mut candidate, bytes)?;
    *directory = candidate;
    Ok(())
}

fn exact_cluster_workspace(geometry: Fat32Geometry, scratch: &mut [u8]) -> Option<&mut [u8]> {
    let length = usize::from(geometry.bytes_per_sector)
        .checked_mul(usize::from(geometry.sectors_per_cluster))?;
    if length == 0 {
        return None;
    }
    scratch.get_mut(..length)
}

pub fn load_fat32_directory<const C: usize, const E: usize, R>(
    geometry: Fat32Geometry,
    first_cluster: u32,
    reader: &mut R,
    cluster_scratch: &mut [u8],
) -> Result<Fat32DirectoryBatch<E>, Fat32Error>
where
    R: Fat32EntryReader + Fat32ClusterReader,
{
    cluster_scratch.fill(0);
    let cluster_bytes = usize::from(geometry.bytes_per_sector)
        .checked_mul(usize::from(geometry.sectors_per_cluster))
        .ok_or(Fat32Error::InvalidDirectoryExtent)?;
    if cluster_scratch.len() != cluster_bytes {
        return Err(Fat32Error::InvalidDirectoryExtent);
    }
    let chain = read_fat32_cluster_chain::<C, _>(geometry, first_cluster, reader)?;
    let mut directory = Fat32DirectoryBatch::new();
    for &cluster in chain.clusters() {
        cluster_scratch.fill(0);
        if reader.read_cluster(cluster, cluster_scratch).is_err() {
            cluster_scratch.fill(0);
            return Err(Fat32Error::DirectoryRead);
        }
        // This batch is private until the whole directory succeeds. A parse error
        // drops it, so rollback does not require another full batch on the stack.
        if let Err(error) = append_fat32_short_directory_inner(
            geometry,
            &mut directory,
            cluster_scratch,
        ) {
            cluster_scratch.fill(0);
            return Err(error);
        }
        cluster_scratch.fill(0);
        if directory.end_of_directory {
            break;
        }
    }
    Ok(directory)
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Fat32RootDirectoryError {
    Lifecycle(Fat32MountError),
    Filesystem(Fat32Error),
}

impl<T: BlockProviderReadTransport, const N: usize, const O: usize>
    Fat32MountedProvider<Fat32BlockMountBackend<'_, T>, N, O>
{
    pub fn load_root_directory<const C: usize, const E: usize>(
        &mut self,
        volume: OpaqueHandle,
        generation: u64,
        root: OpaqueHandle,
        cluster_scratch: &mut [u8],
    ) -> Result<Fat32DirectoryBatch<E>, Fat32RootDirectoryError> {
        cluster_scratch.fill(0);
        let geometry = self
            .mounts
            .geometry(volume, generation, root)
            .map_err(Fat32RootDirectoryError::Lifecycle)?;
        let cluster_scratch = exact_cluster_workspace(geometry, cluster_scratch).ok_or(
            Fat32RootDirectoryError::Filesystem(Fat32Error::InvalidDirectoryExtent),
        )?;
        let mut reader = Fat32BlockFilesystemReader::new(volume, geometry, &mut self.backend);
        load_fat32_directory::<C, E, _>(
            geometry,
            geometry.root_cluster,
            &mut reader,
            cluster_scratch,
        )
        .map_err(Fat32RootDirectoryError::Filesystem)
    }

    pub fn lookup_with_scratch(
        &mut self,
        request: &[u8; LOOKUP_REQUEST_BYTES],
        memory: &mut [u8],
        cluster_scratch: &mut [u8],
    ) -> Result<[u8; LOOKUP_RESPONSE_BYTES], ProtocolError> {
        cluster_scratch.fill(0);
        let result = (|| {
            let request = decode_lookup_request(request, memory.len() as u64)?;
            let start = usize::try_from(request.name.offset())
                .map_err(|_| ProtocolError::InvalidRequest)?;
            let length = usize::try_from(request.name.length())
                .map_err(|_| ProtocolError::InvalidRequest)?;
            let end = start
                .checked_add(length)
                .ok_or(ProtocolError::InvalidRequest)?;
            let name = memory
                .get(start..end)
                .ok_or(ProtocolError::InvalidRequest)?;
            let name = core::str::from_utf8(name).map_err(|_| ProtocolError::InvalidRequest)?;
            let mut utf16 = [0_u16; 255];
            let mut utf16_length = 0;
            for unit in name.encode_utf16() {
                let Some(destination) = utf16.get_mut(utf16_length) else {
                    utf16.fill(0);
                    return Err(ProtocolError::InvalidRequest);
                };
                *destination = unit;
                utf16_length += 1;
            }
            if utf16_length == 0 {
                return Ok(encode_lookup_response(Err(LookupError::InvalidRequest)));
            }
            let directory = match self.load_root_directory::<64, 64>(
                request.volume,
                request.generation,
                request.directory,
                cluster_scratch,
            ) {
                Ok(directory) => directory,
                Err(Fat32RootDirectoryError::Lifecycle(_)) => {
                    utf16.fill(0);
                    return Ok(encode_lookup_response(Err(LookupError::StaleObject)));
                }
                Err(Fat32RootDirectoryError::Filesystem(_)) => {
                    utf16.fill(0);
                    return Ok(encode_lookup_response(Err(LookupError::InvalidRequest)));
                }
            };
            let result = self
                .lookup_root_entry(
                    request.volume,
                    request.generation,
                    request.directory,
                    &directory,
                    &utf16[..utf16_length],
                )
                .map_err(|error| match error {
                    Fat32RootLookupError::Lookup(Fat32Error::LookupNotFound) => {
                        LookupError::NotFound
                    }
                    Fat32RootLookupError::Identity(Fat32ObjectIdentityError::Lifecycle(_))
                    | Fat32RootLookupError::Identity(Fat32ObjectIdentityError::StaleObject) => {
                        LookupError::StaleObject
                    }
                    Fat32RootLookupError::Lookup(_) | Fat32RootLookupError::Identity(_) => {
                        LookupError::InvalidRequest
                    }
                });
            utf16.fill(0);
            Ok(encode_lookup_response(result))
        })();
        cluster_scratch.fill(0);
        result
    }

    pub fn read_with_scratch<const C: usize>(
        &mut self,
        request: &[u8; READ_REQUEST_BYTES],
        memory: &mut [u8],
        staging: &mut [u8],
        cluster_scratch: &mut [u8],
    ) -> Result<[u8; READ_RESPONSE_BYTES], ProtocolError> {
        staging.fill(0);
        cluster_scratch.fill(0);
        let result = (|| {
            let request = decode_read_request(request, memory.len() as u64)?;
            let start = usize::try_from(request.output.offset())
                .map_err(|_| ProtocolError::InvalidRequest)?;
            let length = usize::try_from(request.output.length())
                .map_err(|_| ProtocolError::InvalidRequest)?;
            let end = start
                .checked_add(length)
                .ok_or(ProtocolError::InvalidRequest)?;
            let output = memory
                .get_mut(start..end)
                .ok_or(ProtocolError::InvalidRequest)?;
            let staging = staging
                .get_mut(..length)
                .ok_or(ProtocolError::InvalidRequest)?;
            let result = self
                .read_open_file::<C>(
                    request.volume,
                    request.generation,
                    request.file,
                    request.offset,
                    output,
                    staging,
                    cluster_scratch,
                )
                .map(|()| length as u64)
                .map_err(|error| match error {
                    Fat32OpenReadError::Open(_) => ReadError::StaleObject,
                    Fat32OpenReadError::Filesystem(Fat32Error::FatRead)
                    | Fat32OpenReadError::Filesystem(Fat32Error::DirectoryRead)
                    | Fat32OpenReadError::Filesystem(Fat32Error::FileRead) => ReadError::IoFailure,
                    Fat32OpenReadError::Filesystem(_) => ReadError::InvalidRequest,
                });
            Ok(encode_read_response(result))
        })();
        staging.fill(0);
        cluster_scratch.fill(0);
        result
    }
}

pub struct Fat32LookupProvider<'a, B, const N: usize, const O: usize = 64> {
    provider: Fat32MountedProvider<B, N, O>,
    cluster_scratch: &'a mut [u8],
}

impl<'a, B, const N: usize, const O: usize> Fat32LookupProvider<'a, B, N, O> {
    pub fn new(provider: Fat32MountedProvider<B, N, O>, cluster_scratch: &'a mut [u8]) -> Self {
        cluster_scratch.fill(0);
        Self {
            provider,
            cluster_scratch,
        }
    }

    pub fn into_provider(self) -> Fat32MountedProvider<B, N, O> {
        self.provider
    }
}

impl<T: BlockProviderReadTransport, const N: usize, const O: usize> FilesystemLookupTransport
    for Fat32LookupProvider<'_, Fat32BlockMountBackend<'_, T>, N, O>
{
    fn lookup(
        &mut self,
        request: &[u8; LOOKUP_REQUEST_BYTES],
        memory: &mut [u8],
    ) -> Result<[u8; LOOKUP_RESPONSE_BYTES], ProtocolError> {
        self.provider
            .lookup_with_scratch(request, memory, self.cluster_scratch)
    }
}

pub struct Fat32ReadProvider<
    'a,
    'b,
    B,
    const N: usize,
    const O: usize = 64,
    const C: usize = 64,
> {
    provider: Fat32MountedProvider<B, N, O>,
    staging: &'a mut [u8],
    cluster_scratch: &'b mut [u8],
}

impl<'a, 'b, B, const N: usize, const O: usize, const C: usize>
    Fat32ReadProvider<'a, 'b, B, N, O, C>
{
    pub fn new(
        provider: Fat32MountedProvider<B, N, O>,
        staging: &'a mut [u8],
        cluster_scratch: &'b mut [u8],
    ) -> Self {
        staging.fill(0);
        cluster_scratch.fill(0);
        Self {
            provider,
            staging,
            cluster_scratch,
        }
    }

    pub fn into_provider(self) -> Fat32MountedProvider<B, N, O> {
        self.provider
    }
}

impl<T: BlockProviderReadTransport, const N: usize, const O: usize, const C: usize>
    FilesystemReadTransport
    for Fat32ReadProvider<'_, '_, Fat32BlockMountBackend<'_, T>, N, O, C>
{
    fn read(
        &mut self,
        request: &[u8; READ_REQUEST_BYTES],
        memory: &mut [u8],
    ) -> Result<[u8; READ_RESPONSE_BYTES], ProtocolError> {
        self.provider.read_with_scratch::<C>(
            request,
            memory,
            self.staging,
            self.cluster_scratch,
        )
    }
}

fn append_fat32_short_directory_inner<const N: usize>(
    geometry: Fat32Geometry,
    directory: &mut Fat32DirectoryBatch<N>,
    bytes: &[u8],
) -> Result<(), Fat32Error> {
    if directory.end_of_directory {
        return Err(Fat32Error::DirectoryAlreadyEnded);
    }
    let cluster_bytes = usize::from(geometry.bytes_per_sector)
        .checked_mul(usize::from(geometry.sectors_per_cluster))
        .ok_or(Fat32Error::InvalidDirectoryExtent)?;
    if bytes.is_empty() || bytes.len() > cluster_bytes || bytes.len() % 32 != 0 {
        return Err(Fat32Error::InvalidDirectoryExtent);
    }
    if N == 0 {
        return Err(Fat32Error::DirectoryCapacity);
    }

    let last_cluster = geometry
        .cluster_count
        .checked_add(1)
        .ok_or(Fat32Error::InvalidExtent)?;
    for raw in bytes.chunks_exact(32) {
        if raw[0] == 0 {
            if directory.pending_long_name.active {
                return Err(Fat32Error::InvalidLongNameSequence);
            }
            directory.end_of_directory = true;
            return Ok(());
        }
        if raw[0] == 0xe5 {
            directory.pending_long_name = PendingLongName::EMPTY;
            continue;
        }
        let attributes = raw[11];
        if attributes == 0x0f {
            append_long_name_slot(&mut directory.pending_long_name, raw)?;
            continue;
        }
        if attributes & 0xc0 != 0
            || attributes & 0x18 == 0x18
            || raw[12] & !0x18 != 0
            || raw[13] > 199
        {
            return Err(Fat32Error::InvalidDirectoryEntry);
        }
        let mut short_name = [0; 11];
        short_name.copy_from_slice(&raw[..11]);
        let long_name = finish_long_name(&directory.pending_long_name, &short_name)?;
        directory.pending_long_name = PendingLongName::EMPTY;
        if short_name[0] == 0x05 {
            short_name[0] = 0xe5;
        }
        if !valid_short_component(&short_name[..8], false)
            || !valid_short_component(&short_name[8..], true)
        {
            return Err(Fat32Error::InvalidDirectoryEntry);
        }
        let first_cluster = u32::from(read_u16(raw, 26)) | (u32::from(read_u16(raw, 20)) << 16);
        let file_size = read_u32(raw, 28);
        let volume_label = attributes & 0x08 != 0;
        let is_directory = attributes & 0x10 != 0;
        if volume_label && long_name.is_some() {
            return Err(Fat32Error::InvalidLongNameSequence);
        }
        let valid_cluster = if volume_label {
            first_cluster == 0 && file_size == 0
        } else if is_directory {
            (2..=last_cluster).contains(&first_cluster) && file_size == 0
        } else {
            (first_cluster == 0 && file_size == 0) || (2..=last_cluster).contains(&first_cluster)
        };
        if !valid_cluster {
            return Err(Fat32Error::InvalidDirectoryEntry);
        }
        if directory.length == N {
            return Err(Fat32Error::DirectoryCapacity);
        }
        directory.entries[directory.length] = Fat32ShortDirectoryEntry {
            short_name,
            long_name,
            attributes,
            first_cluster,
            file_size,
        };
        directory.length += 1;
    }
    Ok(())
}

fn append_long_name_slot(pending: &mut PendingLongName, raw: &[u8]) -> Result<(), Fat32Error> {
    let sequence = raw[0];
    let ordinal = sequence & 0x1f;
    let last = sequence & 0x40 != 0;
    if sequence & 0xa0 != 0
        || !(1..=20).contains(&ordinal)
        || raw[12] != 0
        || read_u16(raw, 26) != 0
    {
        return Err(Fat32Error::InvalidLongNameSequence);
    }
    if last {
        if pending.active {
            return Err(Fat32Error::InvalidLongNameSequence);
        }
        *pending = PendingLongName {
            slots: ordinal,
            next_ordinal: ordinal,
            checksum: raw[13],
            ..PendingLongName::EMPTY
        };
        pending.active = true;
    } else if !pending.active || pending.next_ordinal != ordinal || pending.checksum != raw[13] {
        return Err(Fat32Error::InvalidLongNameSequence);
    }

    let offset = usize::from(ordinal - 1) * 13;
    let positions = [1, 3, 5, 7, 9, 14, 16, 18, 20, 22, 24, 28, 30];
    for (index, position) in positions.into_iter().enumerate() {
        pending.utf16[offset + index] = read_u16(raw, position);
    }
    pending.next_ordinal = ordinal - 1;
    Ok(())
}

fn finish_long_name(
    pending: &PendingLongName,
    short_name: &[u8; 11],
) -> Result<Option<Fat32LongName>, Fat32Error> {
    if !pending.active {
        return Ok(None);
    }
    if pending.next_ordinal != 0 || pending.checksum != short_name_checksum(short_name) {
        return Err(Fat32Error::InvalidLongNameSequence);
    }
    let available = usize::from(pending.slots) * 13;
    let mut length = available;
    for index in 0..available {
        match pending.utf16[index] {
            0 => {
                length = index;
                if pending.utf16[index + 1..available]
                    .iter()
                    .any(|&unit| unit != 0xffff)
                {
                    return Err(Fat32Error::InvalidLongNameEncoding);
                }
                break;
            }
            0xffff => return Err(Fat32Error::InvalidLongNameEncoding),
            _ => {}
        }
    }
    if length == 0 || length > 255 || !valid_long_name(&pending.utf16[..length]) {
        return Err(Fat32Error::InvalidLongNameEncoding);
    }
    let mut utf16 = [0; 255];
    utf16[..length].copy_from_slice(&pending.utf16[..length]);
    Ok(Some(Fat32LongName {
        utf16,
        length: length as u8,
    }))
}

fn valid_long_name(units: &[u16]) -> bool {
    if matches!(units.last().copied(), Some(0x20 | 0x2e))
        || units == [0x2e]
        || units == [0x2e, 0x2e]
    {
        return false;
    }
    let mut index = 0;
    while index < units.len() {
        let unit = units[index];
        if unit < 0x20
            || matches!(
                unit,
                0x22 | 0x2a | 0x2f | 0x3a | 0x3c | 0x3e | 0x3f | 0x5c | 0x7c
            )
        {
            return false;
        }
        if (0xd800..=0xdbff).contains(&unit) {
            if index + 1 == units.len() || !(0xdc00..=0xdfff).contains(&units[index + 1]) {
                return false;
            }
            index += 2;
        } else if (0xdc00..=0xdfff).contains(&unit) {
            return false;
        } else {
            index += 1;
        }
    }
    true
}

fn short_name_checksum(short_name: &[u8; 11]) -> u8 {
    short_name.iter().fold(0_u8, |checksum, &byte| {
        checksum.rotate_right(1).wrapping_add(byte)
    })
}

fn valid_short_component(component: &[u8], allow_empty: bool) -> bool {
    let mut padding = false;
    for &byte in component {
        if byte == b' ' {
            padding = true;
        } else if padding
            || byte < 0x20
            || matches!(
                byte,
                b'"' | b'*'
                    | b'+'
                    | b','
                    | b'.'
                    | b'/'
                    | b':'
                    | b';'
                    | b'<'
                    | b'='
                    | b'>'
                    | b'?'
                    | b'['
                    | b'\\'
                    | b']'
                    | b'|'
            )
        {
            return false;
        }
    }
    allow_empty || component.first().copied() != Some(b' ')
}

fn read_selected_entry<R: Fat32EntryReader>(
    geometry: Fat32Geometry,
    cluster: u32,
    reader: &mut R,
) -> Result<u32, Fat32Error> {
    let first = reader
        .read_entry(geometry.active_fat, cluster)
        .map_err(|()| Fat32Error::FatRead)?
        & 0x0fff_ffff;
    if geometry.mirroring_enabled {
        for fat in 1..geometry.fat_count {
            let other = reader
                .read_entry(fat, cluster)
                .map_err(|()| Fat32Error::FatRead)?
                & 0x0fff_ffff;
            if other != first {
                return Err(Fat32Error::MirroredFatMismatch);
            }
        }
    }
    Ok(first)
}

pub fn parse_fat32_fs_info(
    geometry: Fat32Geometry,
    sector_index: u16,
    sector: &[u8; FAT32_BOOT_SECTOR_BYTES],
) -> Result<Fat32FsInfo, Fat32Error> {
    let expected = geometry.fs_info_sector.ok_or(Fat32Error::MissingFsInfo)?;
    if sector_index != expected {
        return Err(Fat32Error::WrongFsInfoSector);
    }
    if read_u32(sector, 0) != 0x4161_5252
        || read_u32(sector, 484) != 0x6141_7272
        || read_u32(sector, 508) != 0xaa55_0000
    {
        return Err(Fat32Error::InvalidFsInfoSignature);
    }
    let free = read_u32(sector, 488);
    let next = read_u32(sector, 492);
    let free_cluster_count = if free == u32::MAX {
        None
    } else if free <= geometry.cluster_count {
        Some(free)
    } else {
        return Err(Fat32Error::InvalidFsInfoHint);
    };
    let last_cluster = geometry
        .cluster_count
        .checked_add(1)
        .ok_or(Fat32Error::InvalidExtent)?;
    let next_free_cluster = if next == u32::MAX {
        None
    } else if (2..=last_cluster).contains(&next) {
        Some(next)
    } else {
        return Err(Fat32Error::InvalidFsInfoHint);
    };
    Ok(Fat32FsInfo {
        free_cluster_count,
        next_free_cluster,
    })
}

fn optional_reserved_sector(value: u16, reserved: u16) -> Result<Option<u16>, Fat32Error> {
    if value == 0 || value == u16::MAX {
        return Ok(None);
    }
    if value >= reserved {
        return Err(Fat32Error::InvalidReservedArea);
    }
    Ok(Some(value))
}

fn read_u16(bytes: &[u8], offset: usize) -> u16 {
    u16::from_le_bytes(bytes[offset..offset + 2].try_into().unwrap())
}

fn read_u32(bytes: &[u8], offset: usize) -> u32 {
    u32::from_le_bytes(bytes[offset..offset + 4].try_into().unwrap())
}

#[cfg(test)]
mod tests {
    use super::*;

    pub(crate) fn boot_sector() -> [u8; FAT32_BOOT_SECTOR_BYTES] {
        let mut sector = [0; FAT32_BOOT_SECTOR_BYTES];
        sector[0..3].copy_from_slice(&[0xeb, 0x58, 0x90]);
        sector[11..13].copy_from_slice(&512_u16.to_le_bytes());
        sector[13] = 8;
        sector[14..16].copy_from_slice(&32_u16.to_le_bytes());
        sector[16] = 2;
        sector[32..36].copy_from_slice(&1_048_576_u32.to_le_bytes());
        sector[36..40].copy_from_slice(&1024_u32.to_le_bytes());
        sector[44..48].copy_from_slice(&2_u32.to_le_bytes());
        sector[48..50].copy_from_slice(&1_u16.to_le_bytes());
        sector[50..52].copy_from_slice(&6_u16.to_le_bytes());
        sector[67..71].copy_from_slice(&0x1234_5678_u32.to_le_bytes());
        sector[510..512].copy_from_slice(&[0x55, 0xaa]);
        sector
    }

    fn fs_info() -> [u8; FAT32_BOOT_SECTOR_BYTES] {
        let mut sector = [0; FAT32_BOOT_SECTOR_BYTES];
        sector[0..4].copy_from_slice(&0x4161_5252_u32.to_le_bytes());
        sector[484..488].copy_from_slice(&0x6141_7272_u32.to_le_bytes());
        sector[488..492].copy_from_slice(&1000_u32.to_le_bytes());
        sector[492..496].copy_from_slice(&3_u32.to_le_bytes());
        sector[508..512].copy_from_slice(&0xaa55_0000_u32.to_le_bytes());
        sector
    }

    fn short_entry(name: &[u8; 11], attributes: u8, cluster: u32, size: u32) -> [u8; 32] {
        let mut entry = [0; 32];
        entry[..11].copy_from_slice(name);
        entry[11] = attributes;
        entry[20..22].copy_from_slice(&((cluster >> 16) as u16).to_le_bytes());
        entry[26..28].copy_from_slice(&(cluster as u16).to_le_bytes());
        entry[28..32].copy_from_slice(&size.to_le_bytes());
        entry
    }

    fn long_entry(ordinal: u8, last: bool, checksum: u8, units: &[u16]) -> [u8; 32] {
        let mut entry = [0xff; 32];
        entry[0] = ordinal | if last { 0x40 } else { 0 };
        entry[11] = 0x0f;
        entry[12] = 0;
        entry[13] = checksum;
        entry[26..28].copy_from_slice(&0_u16.to_le_bytes());
        let positions = [1, 3, 5, 7, 9, 14, 16, 18, 20, 22, 24, 28, 30];
        for (index, position) in positions.into_iter().enumerate() {
            let unit = units
                .get(index)
                .copied()
                .unwrap_or(if index == units.len() { 0 } else { 0xffff });
            entry[position..position + 2].copy_from_slice(&unit.to_le_bytes());
        }
        entry
    }

    fn ascii_utf16<const N: usize>(bytes: &[u8; N]) -> [u16; N] {
        let mut units = [0; N];
        for (unit, &byte) in units.iter_mut().zip(bytes) {
            *unit = u16::from(byte);
        }
        units
    }

    #[test]
    fn parses_exact_bounded_fat32_geometry() {
        let geometry = parse_fat32_boot_sector(&boot_sector()).unwrap();
        assert_eq!(geometry.bytes_per_sector, 512);
        assert_eq!(geometry.data_start_sector, 2080);
        assert_eq!(geometry.cluster_count, 130_812);
        assert_eq!(geometry.root_cluster, 2);
        assert_eq!(geometry.fs_info_sector, Some(1));
        assert_eq!(geometry.backup_boot_sector, Some(6));
        assert_eq!(geometry.volume_id, 0x1234_5678);
    }

    #[test]
    fn mount_table_issues_exact_root_identity_and_invalidates_it_on_unmount() {
        let geometry = parse_fat32_boot_sector(&boot_sector()).unwrap();
        let volume = OpaqueHandle::new(4, 7).unwrap();
        let other = OpaqueHandle::new(5, 7).unwrap();
        let mut mounts = Fat32MountTable::<1>::new();
        let first = mounts.mount(volume, geometry).unwrap();
        assert_eq!(first.generation, 1);
        assert_eq!(first.root, OpaqueHandle::new(0, 1).unwrap());
        assert_eq!(
            mounts.geometry(volume, first.generation, first.root),
            Ok(geometry)
        );
        assert_eq!(
            mounts.mount(volume, geometry),
            Err(Fat32MountError::AlreadyMounted)
        );
        assert_eq!(
            mounts.mount(other, geometry),
            Err(Fat32MountError::Capacity)
        );
        assert_eq!(
            mounts.geometry(volume, first.generation + 1, first.root),
            Err(Fat32MountError::StaleMount)
        );
        assert_eq!(
            mounts.unmount(volume, first.generation),
            Ok(Fat32Unmounted {
                serial: 1,
                root: first.root,
            })
        );
        assert_eq!(
            mounts.unmount(volume, first.generation),
            Err(Fat32MountError::StaleMount)
        );
        assert_eq!(
            mounts.geometry(volume, first.generation, first.root),
            Err(Fat32MountError::StaleMount)
        );
        let second = mounts.mount(volume, geometry).unwrap();
        assert_eq!(second.generation, 2);
        assert_eq!(second.root, OpaqueHandle::new(0, 2).unwrap());
        assert_ne!(first, second);
    }

    #[test]
    fn mount_generation_exhaustion_never_reuses_lifecycle_or_root_identity() {
        let geometry = parse_fat32_boot_sector(&boot_sector()).unwrap();
        let volume = OpaqueHandle::new(4, 7).unwrap();
        let mut mounts =
            Fat32MountTable::<1>::with_next_generations(u64::MAX, u32::MAX, u64::MAX);
        let final_mount = mounts.mount(volume, geometry).unwrap();
        assert_eq!(final_mount.generation, u64::MAX);
        assert_eq!(final_mount.root.generation(), u32::MAX);
        assert_eq!(
            mounts.unmount(volume, final_mount.generation),
            Ok(Fat32Unmounted {
                serial: u64::MAX,
                root: final_mount.root,
            })
        );
        assert_eq!(
            mounts.mount(volume, geometry),
            Err(Fat32MountError::GenerationExhausted)
        );
    }

    #[test]
    fn unmount_completion_exhaustion_preserves_the_exact_live_mount() {
        let geometry = parse_fat32_boot_sector(&boot_sector()).unwrap();
        let volume = OpaqueHandle::new(4, 7).unwrap();
        let mut mounts = Fat32MountTable::<1>::with_next_generations(1, 1, u64::MAX);
        let first = mounts.mount(volume, geometry).unwrap();
        assert_eq!(
            mounts.unmount(volume, first.generation),
            Ok(Fat32Unmounted {
                serial: u64::MAX,
                root: first.root,
            })
        );
        let second = mounts.mount(volume, geometry).unwrap();
        assert_eq!(
            mounts.unmount(volume, second.generation),
            Err(Fat32MountError::CompletionExhausted)
        );
        assert_eq!(
            mounts.geometry(volume, second.generation, second.root),
            Ok(geometry)
        );
    }

    struct MountBackend {
        sector: [u8; FAT32_BOOT_SECTOR_BYTES],
        fail: bool,
        requested: Option<OpaqueHandle>,
        destination_was_zero: bool,
    }

    unsafe impl Fat32MountBackend for MountBackend {
        type Error = u8;

        fn read_boot_sector(
            &mut self,
            volume: OpaqueHandle,
            output: &mut [u8; FAT32_BOOT_SECTOR_BYTES],
        ) -> Result<(), Self::Error> {
            self.requested = Some(volume);
            self.destination_was_zero = output.iter().all(|byte| *byte == 0);
            if self.fail {
                output.fill(0xaa);
                return Err(9);
            }
            *output = self.sector;
            Ok(())
        }
    }

    struct BlockReadTransport {
        session: BlockOpaqueHandle,
        response: Result<u64, BlockReadError>,
        calls: u8,
    }

    struct PatternBlockTransport {
        session: BlockOpaqueHandle,
        calls: [u64; 16],
        count: usize,
        short_at: Option<usize>,
    }

    pub(super) struct FilesystemImageTransport {
        session: BlockOpaqueHandle,
        calls: [u64; 8],
        count: usize,
    }

    impl FilesystemImageTransport {
        pub(super) fn new(session: BlockOpaqueHandle) -> Self {
            Self {
                session,
                calls: [0; 8],
                count: 0,
            }
        }

        pub(super) fn calls(&self) -> &[u64] {
            &self.calls[..self.count]
        }
    }

    impl BlockProviderReadTransport for FilesystemImageTransport {
        fn read(
            &mut self,
            request: &[u8; mrml_interface_storage_block_provider_v1::READ_REQUEST_BYTES],
            memory: &mut [u8],
        ) -> Result<
            [u8; mrml_interface_storage_block_provider_v1::READ_RESPONSE_BYTES],
            BlockProtocolError,
        > {
            use mrml_interface_storage_block_provider_v1::{
                decode_read_request, encode_read_response,
            };

            let request = decode_read_request(request, memory.len() as u64)?;
            assert_eq!(request.session, self.session);
            self.calls[self.count] = request.lba;
            self.count += 1;
            memory.fill(0);
            match request.lba {
                0 => memory[..FAT32_BOOT_SECTOR_BYTES].copy_from_slice(&boot_sector()),
                4 | 132 => {
                    memory[8..12].copy_from_slice(&0x0fff_ffff_u32.to_le_bytes());
                    memory[20..24].copy_from_slice(&0x0fff_ffff_u32.to_le_bytes());
                }
                260 => {
                    memory[..32].copy_from_slice(&short_entry(b"KERNEL  MRP", 0x20, 5, 4096));
                }
                263 => {
                    for (index, byte) in memory.iter_mut().enumerate() {
                        *byte = index as u8;
                    }
                }
                _ => {
                    return Ok(encode_read_response(Err(BlockReadError::IoFailure)));
                }
            }
            Ok(encode_read_response(Ok(memory.len() as u64)))
        }
    }

    impl BlockProviderReadTransport for PatternBlockTransport {
        fn read(
            &mut self,
            request: &[u8; mrml_interface_storage_block_provider_v1::READ_REQUEST_BYTES],
            memory: &mut [u8],
        ) -> Result<
            [u8; mrml_interface_storage_block_provider_v1::READ_RESPONSE_BYTES],
            BlockProtocolError,
        > {
            use mrml_interface_storage_block_provider_v1::{
                decode_read_request, encode_read_response,
            };

            let request = decode_read_request(request, memory.len() as u64)?;
            assert_eq!(request.session, self.session);
            assert_eq!(request.sector_count, 1);
            self.calls[self.count] = request.lba;
            for (index, byte) in memory.iter_mut().enumerate() {
                *byte = (request.lba as u8).wrapping_add(index as u8);
            }
            let transferred = if self.short_at == Some(self.count) {
                memory.len() as u64 / 2
            } else {
                memory.len() as u64
            };
            self.count += 1;
            Ok(encode_read_response(Ok(transferred)))
        }
    }

    impl BlockProviderReadTransport for BlockReadTransport {
        fn read(
            &mut self,
            request: &[u8; mrml_interface_storage_block_provider_v1::READ_REQUEST_BYTES],
            memory: &mut [u8],
        ) -> Result<
            [u8; mrml_interface_storage_block_provider_v1::READ_RESPONSE_BYTES],
            BlockProtocolError,
        > {
            use mrml_interface_storage_block_provider_v1::{
                decode_read_request, encode_read_response,
            };

            let decoded = decode_read_request(request, memory.len() as u64)?;
            assert_eq!(decoded.session, self.session);
            assert_eq!(decoded.lba, 0);
            assert_eq!(decoded.sector_count, 1);
            assert_eq!(decoded.output.offset(), 0);
            assert_eq!(decoded.output.length(), memory.len() as u64);
            self.calls = self.calls.checked_add(1).unwrap();
            if self.response.is_ok() {
                memory[..FAT32_BOOT_SECTOR_BYTES].copy_from_slice(&boot_sector());
                memory[FAT32_BOOT_SECTOR_BYTES..].fill(0xcc);
            }
            Ok(encode_read_response(self.response))
        }
    }

    pub(super) fn block_binding(
        volume: OpaqueHandle,
        session: BlockOpaqueHandle,
    ) -> Fat32BlockBinding {
        // SAFETY: This test fixture defines `session` as the exact backing session
        // for `volume`; production callers must obtain the association from the runtime.
        unsafe { Fat32BlockBinding::new(volume, session, 4096).unwrap() }
    }

    #[test]
    fn block_mount_backend_reads_one_exact_logical_block_and_erases_scratch() {
        let volume = OpaqueHandle::new(4, 7).unwrap();
        let session = BlockOpaqueHandle::new(9, 11).unwrap();
        let transport = BlockReadTransport {
            session,
            response: Ok(4096),
            calls: 0,
        };
        let mut scratch = [0xaa; 4096];
        let mut output = [0xbb; FAT32_BOOT_SECTOR_BYTES];
        let returned = {
            let mut backend = Fat32BlockMountBackend::new(
                block_binding(volume, session),
                transport,
                &mut scratch,
            )
            .unwrap();
            backend.read_boot_sector(volume, &mut output).unwrap();
            backend.into_transport()
        };
        assert_eq!(returned.calls, 1);
        assert_eq!(output, boot_sector());
        assert_eq!(scratch, [0; 4096]);
    }

    #[test]
    fn block_mount_backend_rejects_volume_mismatch_without_io() {
        let volume = OpaqueHandle::new(4, 7).unwrap();
        let other = OpaqueHandle::new(5, 7).unwrap();
        let session = BlockOpaqueHandle::new(9, 11).unwrap();
        let transport = BlockReadTransport {
            session,
            response: Ok(4096),
            calls: 0,
        };
        let mut scratch = [0xaa; 4096];
        let mut output = [0xbb; FAT32_BOOT_SECTOR_BYTES];
        let returned = {
            let mut backend = Fat32BlockMountBackend::new(
                block_binding(volume, session),
                transport,
                &mut scratch,
            )
            .unwrap();
            assert_eq!(
                backend.read_boot_sector(other, &mut output),
                Err(Fat32BlockMountError::VolumeMismatch)
            );
            backend.into_transport()
        };
        assert_eq!(returned.calls, 0);
        assert_eq!(output, [0; FAT32_BOOT_SECTOR_BYTES]);
        assert_eq!(scratch, [0; 4096]);
    }

    #[test]
    fn block_mount_backend_preserves_typed_error_and_rejects_short_completion() {
        let volume = OpaqueHandle::new(4, 7).unwrap();
        let session = BlockOpaqueHandle::new(9, 11).unwrap();
        for (response, expected) in [
            (
                Err(BlockReadError::StaleObject),
                Fat32BlockMountError::Read(BlockReadError::StaleObject),
            ),
            (Ok(512), Fat32BlockMountError::ShortRead),
        ] {
            let transport = BlockReadTransport {
                session,
                response,
                calls: 0,
            };
            let mut scratch = [0xaa; 4096];
            let mut output = [0xbb; FAT32_BOOT_SECTOR_BYTES];
            {
                let mut backend = Fat32BlockMountBackend::new(
                    block_binding(volume, session),
                    transport,
                    &mut scratch,
                )
                .unwrap();
                assert_eq!(backend.read_boot_sector(volume, &mut output), Err(expected));
            }
            assert_eq!(output, [0; FAT32_BOOT_SECTOR_BYTES]);
            assert_eq!(scratch, [0; 4096]);
        }
    }

    #[test]
    fn block_mount_backend_rejects_and_erases_wrong_scratch_size() {
        let volume = OpaqueHandle::new(4, 7).unwrap();
        let session = BlockOpaqueHandle::new(9, 11).unwrap();
        let transport = BlockReadTransport {
            session,
            response: Ok(4096),
            calls: 0,
        };
        let mut scratch = [0xaa; 512];
        assert!(matches!(
            Fat32BlockMountBackend::new(block_binding(volume, session), transport, &mut scratch),
            Err(Fat32BlockMountError::InvalidScratch)
        ));
        assert_eq!(scratch, [0; 512]);
    }

    #[test]
    fn bound_volume_reader_composes_unaligned_cross_block_bytes_atomically() {
        let volume = OpaqueHandle::new(4, 7).unwrap();
        let session = BlockOpaqueHandle::new(9, 11).unwrap();
        let transport = PatternBlockTransport {
            session,
            calls: [0; 16],
            count: 0,
            short_at: None,
        };
        let mut scratch = [0xaa; 4096];
        let mut output = [0xbb; 20];
        let returned = {
            let mut backend =
                Fat32BlockMountBackend::new(block_binding(volume, session), transport, &mut scratch)
                    .unwrap();
            backend
                .read_volume_bytes(volume, 4090, &mut output)
                .unwrap();
            backend.into_transport()
        };
        assert_eq!(&returned.calls[..returned.count], &[0, 1]);
        assert_eq!(&output[..6], &[250, 251, 252, 253, 254, 255]);
        assert_eq!(&output[6..], &[1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14]);
        assert_eq!(scratch, [0; 4096]);
    }

    #[test]
    fn bound_volume_reader_erases_partial_output_after_short_later_block() {
        let volume = OpaqueHandle::new(4, 7).unwrap();
        let session = BlockOpaqueHandle::new(9, 11).unwrap();
        let transport = PatternBlockTransport {
            session,
            calls: [0; 16],
            count: 0,
            short_at: Some(1),
        };
        let mut scratch = [0xaa; 4096];
        let mut output = [0xbb; 20];
        {
            let mut backend =
                Fat32BlockMountBackend::new(block_binding(volume, session), transport, &mut scratch)
                    .unwrap();
            assert_eq!(
                backend.read_volume_bytes(volume, 4090, &mut output),
                Err(Fat32BlockMountError::ShortRead)
            );
        }
        assert_eq!(output, [0; 20]);
        assert_eq!(scratch, [0; 4096]);
    }

    #[test]
    fn block_filesystem_reader_derives_checked_fat_and_cluster_offsets() {
        let volume = OpaqueHandle::new(4, 7).unwrap();
        let session = BlockOpaqueHandle::new(9, 11).unwrap();
        let transport = PatternBlockTransport {
            session,
            calls: [0; 16],
            count: 0,
            short_at: None,
        };
        let mut scratch = [0xaa; 4096];
        let returned = {
            let mut backend =
                Fat32BlockMountBackend::new(block_binding(volume, session), transport, &mut scratch)
                    .unwrap();
            let geometry = parse_fat32_boot_sector(&boot_sector()).unwrap();
            let mut reader = Fat32BlockFilesystemReader::new(volume, geometry, &mut backend);
            assert_eq!(reader.read_entry(0, 2), Ok(u32::from_le_bytes([12, 13, 14, 15])));
            let mut cluster = [0; 4096];
            reader.read_cluster(2, &mut cluster).unwrap();
            assert_eq!(&cluster[..4], &[4, 5, 6, 7]);
            assert_eq!(&cluster[4092..], &[0, 1, 2, 3]);
            assert_eq!(reader.read_entry(2, 2), Err(()));
            assert_eq!(reader.read_cluster(1, &mut cluster), Err(()));
            assert_eq!(cluster, [0; 4096]);
            backend.into_transport()
        };
        assert_eq!(&returned.calls[..returned.count], &[4, 260]);
        assert_eq!(scratch, [0; 4096]);
    }

    #[test]
    fn canonical_mount_transport_publishes_exact_lifecycle_response() {
        use mrml_interface_storage_filesystem_v3::{
            decode_mount_response, encode_mount_request, BorrowedReadView,
        };

        let volume = OpaqueHandle::new(4, 7).unwrap();
        let session = BlockOpaqueHandle::new(9, 11).unwrap();
        let transport = BlockReadTransport {
            session,
            response: Ok(4096),
            calls: 0,
        };
        let mut scratch = [0xaa; 4096];
        let backend =
            Fat32BlockMountBackend::new(block_binding(volume, session), transport, &mut scratch)
                .unwrap();
        let mut provider = Fat32MountedProvider::<_, 1>::new(backend);
        let request = encode_mount_request(
            volume,
            BorrowedReadView::within(0, 0, 0).unwrap(),
        )
        .unwrap();
        let response = FilesystemMountTransport::mount(&mut provider, &request, &mut []).unwrap();
        let mounted = decode_mount_response(&response).unwrap().unwrap();
        assert_eq!(mounted.generation, 1);
        assert_eq!(mounted.root, OpaqueHandle::new(0, 1).unwrap());
        assert_eq!(
            provider.geometry(volume, mounted.generation, mounted.root),
            Ok(parse_fat32_boot_sector(&boot_sector()).unwrap())
        );
    }

    #[test]
    fn canonical_mount_transport_rejects_options_before_block_io() {
        use mrml_interface_storage_filesystem_v3::{
            decode_mount_response, encode_mount_request, BorrowedReadView,
        };

        let volume = OpaqueHandle::new(4, 7).unwrap();
        let session = BlockOpaqueHandle::new(9, 11).unwrap();
        let transport = BlockReadTransport {
            session,
            response: Ok(4096),
            calls: 0,
        };
        let mut scratch = [0xaa; 4096];
        let backend =
            Fat32BlockMountBackend::new(block_binding(volume, session), transport, &mut scratch)
                .unwrap();
        let mut provider = Fat32MountedProvider::<_, 1>::new(backend);
        let request = encode_mount_request(
            volume,
            BorrowedReadView::within(0, 1, 1).unwrap(),
        )
        .unwrap();
        let response = FilesystemMountTransport::mount(&mut provider, &request, &mut [7]).unwrap();
        assert_eq!(
            decode_mount_response(&response),
            Ok(Err(MountError::InvalidRequest))
        );
        assert_eq!(provider.into_backend().into_transport().calls, 0);
    }

    #[test]
    fn canonical_mount_transport_maps_stale_block_session_without_state() {
        use mrml_interface_storage_filesystem_v3::{
            decode_mount_response, encode_mount_request, BorrowedReadView,
        };

        let volume = OpaqueHandle::new(4, 7).unwrap();
        let session = BlockOpaqueHandle::new(9, 11).unwrap();
        let transport = BlockReadTransport {
            session,
            response: Err(BlockReadError::StaleObject),
            calls: 0,
        };
        let mut scratch = [0xaa; 4096];
        let backend =
            Fat32BlockMountBackend::new(block_binding(volume, session), transport, &mut scratch)
                .unwrap();
        let mut provider = Fat32MountedProvider::<_, 1>::new(backend);
        let request = encode_mount_request(
            volume,
            BorrowedReadView::within(0, 0, 0).unwrap(),
        )
        .unwrap();
        let response = FilesystemMountTransport::mount(&mut provider, &request, &mut []).unwrap();
        assert_eq!(
            decode_mount_response(&response),
            Ok(Err(MountError::StaleObject))
        );
        assert_eq!(provider.into_backend().into_transport().calls, 1);
    }

    #[test]
    fn canonical_unmount_transport_invalidates_exact_mount_once() {
        use mrml_interface_storage_filesystem_v3::{
            decode_mount_response, decode_unmount_response, encode_mount_request,
            encode_unmount_request, BorrowedReadView,
        };

        let volume = OpaqueHandle::new(4, 7).unwrap();
        let session = BlockOpaqueHandle::new(9, 11).unwrap();
        let transport = BlockReadTransport {
            session,
            response: Ok(4096),
            calls: 0,
        };
        let mut scratch = [0xaa; 4096];
        let backend =
            Fat32BlockMountBackend::new(block_binding(volume, session), transport, &mut scratch)
                .unwrap();
        let mut provider = Fat32MountedProvider::<_, 1>::new(backend);
        let mount_request = encode_mount_request(
            volume,
            BorrowedReadView::within(0, 0, 0).unwrap(),
        )
        .unwrap();
        let mounted = decode_mount_response(
            &FilesystemMountTransport::mount(&mut provider, &mount_request, &mut []).unwrap(),
        )
        .unwrap()
        .unwrap();
        let request = encode_unmount_request(volume, mounted.generation).unwrap();
        let response = FilesystemUnmountTransport::unmount(&mut provider, &request).unwrap();
        assert_eq!(decode_unmount_response(&response), Ok(Ok(1)));
        let replay = FilesystemUnmountTransport::unmount(&mut provider, &request).unwrap();
        assert_eq!(
            decode_unmount_response(&replay),
            Ok(Err(UnmountError::StaleObject))
        );
        assert_eq!(
            provider.geometry(volume, mounted.generation, mounted.root),
            Err(Fat32MountError::StaleMount)
        );
    }

    #[test]
    fn mounted_root_loader_reads_exact_fat_chain_and_directory_cluster() {
        let volume = OpaqueHandle::new(4, 7).unwrap();
        let session = BlockOpaqueHandle::new(9, 11).unwrap();
        let transport = FilesystemImageTransport {
            session,
            calls: [0; 8],
            count: 0,
        };
        let mut block_scratch = [0xaa; 4096];
        let backend =
            Fat32BlockMountBackend::new(block_binding(volume, session), transport, &mut block_scratch)
                .unwrap();
        let mut provider = Fat32MountedProvider::<_, 1>::new(backend);
        let mounted = provider.mount(volume).unwrap();
        let mut cluster_scratch = [0xbb; 4096];
        let directory = provider
            .load_root_directory::<4, 4>(
                volume,
                mounted.generation,
                mounted.root,
                &mut cluster_scratch,
            )
            .unwrap();
        assert_eq!(directory.entries().len(), 1);
        assert_eq!(directory.entries()[0].short_name, *b"KERNEL  MRP");
        assert!(directory.end_of_directory);
        assert_eq!(cluster_scratch, [0; 4096]);

        let wrong_root = OpaqueHandle::new(mounted.root.index(), 2).unwrap();
        assert_eq!(
            provider.load_root_directory::<4, 4>(
                volume,
                mounted.generation,
                wrong_root,
                &mut cluster_scratch,
            ),
            Err(Fat32RootDirectoryError::Lifecycle(Fat32MountError::StaleMount))
        );
        let transport = provider.into_backend().into_transport();
        assert_eq!(&transport.calls[..transport.count], &[0, 4, 132, 260]);
        assert_eq!(block_scratch, [0; 4096]);
    }

    #[test]
    fn root_lookup_identity_is_stable_bounded_and_invalidated_by_unmount() {
        let volume = OpaqueHandle::new(4, 7).unwrap();
        let backend = MountBackend {
            sector: boot_sector(),
            fail: false,
            requested: None,
            destination_was_zero: false,
        };
        let mut provider = Fat32MountedProvider::<_, 1, 1>::new(backend);
        let mounted = provider.mount(volume).unwrap();
        let directory = parse_fat32_short_directory::<2>(
            parse_fat32_boot_sector(&boot_sector()).unwrap(),
            &short_entry(b"KERNEL  MRP", 0x20, 5, 4096),
        )
        .unwrap();
        let object = provider
            .lookup_root_entry(
                volume,
                mounted.generation,
                mounted.root,
                &directory,
                &ascii_utf16(b"kernel.mrp"),
            )
            .unwrap();
        assert_eq!(object, 1);
        assert_eq!(
            provider.lookup_root_entry(
                volume,
                mounted.generation,
                mounted.root,
                &directory,
                &ascii_utf16(b"KERNEL.MRP"),
            ),
            Ok(object)
        );
        assert_eq!(
            provider.root_entry(volume, mounted.generation, mounted.root, object),
            Ok(directory.entries()[0])
        );

        let other = Fat32ShortDirectoryEntry {
            short_name: *b"RECOVERYMRP",
            long_name: None,
            attributes: 0x20,
            first_cluster: 6,
            file_size: 1024,
        };
        assert_eq!(
            provider.identify_root_entry(volume, mounted.generation, mounted.root, other),
            Err(Fat32ObjectIdentityError::Capacity)
        );
        provider.unmount(volume, mounted.generation).unwrap();
        assert_eq!(
            provider.root_entry(volume, mounted.generation, mounted.root, object),
            Err(Fat32ObjectIdentityError::Lifecycle(Fat32MountError::StaleMount))
        );
        let remounted = provider.mount(volume).unwrap();
        assert_eq!(
            provider.lookup_root_entry(
                volume,
                remounted.generation,
                remounted.root,
                &directory,
                &ascii_utf16(b"KERNEL.MRP"),
            ),
            Ok(2)
        );
    }

    #[test]
    fn root_lookup_object_generation_exhaustion_never_reuses_identity() {
        let volume = OpaqueHandle::new(4, 7).unwrap();
        let backend = MountBackend {
            sector: boot_sector(),
            fail: false,
            requested: None,
            destination_was_zero: false,
        };
        let mut provider = Fat32MountedProvider::<_, 1, 1>::new(backend);
        provider.set_next_object_for_test(u64::MAX);
        let mounted = provider.mount(volume).unwrap();
        let entry = file_entry(5, 1);
        assert_eq!(
            provider.identify_root_entry(volume, mounted.generation, mounted.root, entry),
            Ok(u64::MAX)
        );
        provider.unmount(volume, mounted.generation).unwrap();
        let remounted = provider.mount(volume).unwrap();
        assert_eq!(
            provider.identify_root_entry(volume, remounted.generation, remounted.root, entry),
            Err(Fat32ObjectIdentityError::GenerationExhausted)
        );
    }

    #[test]
    fn open_handles_require_activation_and_close_without_reuse() {
        let volume = OpaqueHandle::new(4, 7).unwrap();
        let backend = MountBackend {
            sector: boot_sector(),
            fail: false,
            requested: None,
            destination_was_zero: false,
        };
        let mut provider = Fat32MountedProvider::<_, 1, 1>::new(backend);
        let mounted = provider.mount(volume).unwrap();
        let entry = file_entry(5, 4096);
        let object = provider
            .identify_root_entry(volume, mounted.generation, mounted.root, entry)
            .unwrap();
        let reservation = provider
            .reserve_open(volume, mounted.generation, mounted.root, object)
            .unwrap();
        let handle = provider.activate_open(reservation).unwrap();
        assert_eq!(
            provider.open_entry(volume, mounted.generation, handle),
            Ok(entry)
        );
        assert_eq!(
            provider.open_entry(OpaqueHandle::new(5, 7).unwrap(), mounted.generation, handle),
            Err(Fat32OpenError::StaleHandle)
        );
        provider.close_open(handle).unwrap();
        assert_eq!(
            provider.open_entry(volume, mounted.generation, handle),
            Err(Fat32OpenError::StaleHandle)
        );
        assert_eq!(
            provider.close_open(handle),
            Err(Fat32OpenError::StaleHandle)
        );

        let next = provider
            .reserve_open(volume, mounted.generation, mounted.root, object)
            .unwrap();
        let next_handle = provider.activate_open(next).unwrap();
        assert_ne!(next_handle, handle);
        assert_eq!(next_handle.generation(), handle.generation() + 1);
    }

    #[test]
    fn cancelled_open_reservations_advance_generation_and_release_capacity() {
        let volume = OpaqueHandle::new(4, 7).unwrap();
        let backend = MountBackend {
            sector: boot_sector(),
            fail: false,
            requested: None,
            destination_was_zero: false,
        };
        let mut provider = Fat32MountedProvider::<_, 1, 1>::new(backend);
        let mounted = provider.mount(volume).unwrap();
        let object = provider
            .identify_root_entry(
                volume,
                mounted.generation,
                mounted.root,
                file_entry(5, 4096),
            )
            .unwrap();
        let reservation = provider
            .reserve_open(volume, mounted.generation, mounted.root, object)
            .unwrap();
        assert_eq!(
            provider.reserve_open(volume, mounted.generation, mounted.root, object),
            Err(Fat32OpenError::Capacity)
        );
        let generation = reservation.generation;
        provider.cancel_open(reservation).unwrap();
        let replacement = provider
            .reserve_open(volume, mounted.generation, mounted.root, object)
            .unwrap();
        assert_eq!(replacement.generation, generation + 1);
    }

    #[test]
    fn unmount_invalidates_active_and_reserved_open_state() {
        let volume = OpaqueHandle::new(4, 7).unwrap();
        let backend = MountBackend {
            sector: boot_sector(),
            fail: false,
            requested: None,
            destination_was_zero: false,
        };
        let mut provider = Fat32MountedProvider::<_, 1, 2>::new(backend);
        let mounted = provider.mount(volume).unwrap();
        let object = provider
            .identify_root_entry(
                volume,
                mounted.generation,
                mounted.root,
                file_entry(5, 4096),
            )
            .unwrap();
        let active = provider
            .reserve_open(volume, mounted.generation, mounted.root, object)
            .and_then(|reservation| provider.activate_open(reservation))
            .unwrap();
        let reserved = provider
            .reserve_open(volume, mounted.generation, mounted.root, object)
            .unwrap();
        provider.unmount(volume, mounted.generation).unwrap();
        assert_eq!(
            provider.open_entry(volume, mounted.generation, active),
            Err(Fat32OpenError::StaleHandle)
        );
        assert_eq!(
            provider.activate_open(reserved),
            Err(Fat32OpenError::InvalidReservation)
        );
    }

    #[test]
    fn exhausted_open_generation_retires_slot_permanently() {
        let volume = OpaqueHandle::new(4, 7).unwrap();
        let backend = MountBackend {
            sector: boot_sector(),
            fail: false,
            requested: None,
            destination_was_zero: false,
        };
        let mut provider = Fat32MountedProvider::<_, 1, 1>::new(backend);
        provider.set_open_generation_for_test(0, u32::MAX);
        let mounted = provider.mount(volume).unwrap();
        let object = provider
            .identify_root_entry(
                volume,
                mounted.generation,
                mounted.root,
                file_entry(5, 4096),
            )
            .unwrap();
        let handle = provider
            .reserve_open(volume, mounted.generation, mounted.root, object)
            .and_then(|reservation| provider.activate_open(reservation))
            .unwrap();
        assert_eq!(handle.generation(), u32::MAX);
        provider.close_open(handle).unwrap();
        assert_eq!(
            provider.reserve_open(volume, mounted.generation, mounted.root, object),
            Err(Fat32OpenError::Capacity)
        );
    }

    #[test]
    fn active_open_handle_reads_exact_file_range_and_close_blocks_io() {
        let volume = OpaqueHandle::new(4, 7).unwrap();
        let session = BlockOpaqueHandle::new(9, 11).unwrap();
        let transport = FilesystemImageTransport {
            session,
            calls: [0; 8],
            count: 0,
        };
        let mut block_scratch = [0xaa; 4096];
        let backend =
            Fat32BlockMountBackend::new(block_binding(volume, session), transport, &mut block_scratch)
                .unwrap();
        let mut provider = Fat32MountedProvider::<_, 1, 1>::new(backend);
        let mounted = provider.mount(volume).unwrap();
        let entry = file_entry(5, 4096);
        let object = provider
            .identify_root_entry(volume, mounted.generation, mounted.root, entry)
            .unwrap();
        let handle = provider
            .reserve_open(volume, mounted.generation, mounted.root, object)
            .and_then(|reservation| provider.activate_open(reservation))
            .unwrap();
        let mut output = [0xcc; 8];
        let mut staging = [0xdd; 8];
        let mut cluster_scratch = [0xee; 4096];
        provider
            .read_open_file::<1>(
                volume,
                mounted.generation,
                handle,
                3,
                &mut output,
                &mut staging,
                &mut cluster_scratch,
            )
            .unwrap();
        assert_eq!(output, [3, 4, 5, 6, 7, 8, 9, 10]);
        assert_eq!(staging, [0; 8]);
        assert_eq!(cluster_scratch, [0; 4096]);
        provider.close_open(handle).unwrap();
        output.fill(0xcc);
        assert_eq!(
            provider.read_open_file::<1>(
                volume,
                mounted.generation,
                handle,
                3,
                &mut output,
                &mut staging,
                &mut cluster_scratch,
            ),
            Err(Fat32OpenReadError::Open(Fat32OpenError::StaleHandle))
        );
        assert_eq!(output, [0xcc; 8]);
        let backend = provider.into_backend();
        let transport = backend.into_transport();
        assert_eq!(&transport.calls[..transport.count], &[0, 4, 132, 263]);
    }

    #[test]
    fn canonical_read_transport_publishes_only_borrowed_output_range() {
        use mrml_interface_storage_filesystem_v3::{
            decode_read_response, encode_read_request, BorrowedWriteView,
        };

        let volume = OpaqueHandle::new(4, 7).unwrap();
        let session = BlockOpaqueHandle::new(9, 11).unwrap();
        let transport = FilesystemImageTransport {
            session,
            calls: [0; 8],
            count: 0,
        };
        let mut block_scratch = [0xaa; 4096];
        let backend =
            Fat32BlockMountBackend::new(block_binding(volume, session), transport, &mut block_scratch)
                .unwrap();
        let mut provider = Fat32MountedProvider::<_, 1, 1>::new(backend);
        let mounted = provider.mount(volume).unwrap();
        let entry = file_entry(5, 4096);
        let object = provider
            .identify_root_entry(volume, mounted.generation, mounted.root, entry)
            .unwrap();
        let handle = provider
            .reserve_open(volume, mounted.generation, mounted.root, object)
            .and_then(|reservation| provider.activate_open(reservation))
            .unwrap();
        let mut staging = [0xdd; 16];
        let mut cluster_scratch = [0xee; 4096];
        let mut read = Fat32ReadProvider::<_, 1, 1, 1>::new(
            provider,
            &mut staging,
            &mut cluster_scratch,
        );
        let view = BorrowedWriteView::within(4, 8, 16).unwrap();
        let request = encode_read_request(volume, mounted.generation, handle, 3, view).unwrap();
        let mut memory = [0xcc; 16];
        let response = FilesystemReadTransport::read(&mut read, &request, &mut memory).unwrap();
        assert_eq!(decode_read_response(&response, 8), Ok(Ok(8)));
        assert_eq!(&memory[..4], &[0xcc; 4]);
        assert_eq!(&memory[4..12], &[3, 4, 5, 6, 7, 8, 9, 10]);
        assert_eq!(&memory[12..], &[0xcc; 4]);
        let stale = OpaqueHandle::new(handle.index(), handle.generation() + 1).unwrap();
        let request = encode_read_request(volume, mounted.generation, stale, 3, view).unwrap();
        memory.fill(0xcc);
        let response = FilesystemReadTransport::read(&mut read, &request, &mut memory).unwrap();
        assert_eq!(
            decode_read_response(&response, 8),
            Ok(Err(ReadError::StaleObject))
        );
        assert_eq!(memory, [0xcc; 16]);
        let _provider = read.into_provider();
        assert_eq!(staging, [0; 16]);
        assert_eq!(cluster_scratch, [0; 4096]);
    }

    #[test]
    fn root_lookup_rejects_volume_label_as_object_identity() {
        let volume = OpaqueHandle::new(4, 7).unwrap();
        let backend = MountBackend {
            sector: boot_sector(),
            fail: false,
            requested: None,
            destination_was_zero: false,
        };
        let mut provider = Fat32MountedProvider::<_, 1, 1>::new(backend);
        let mounted = provider.mount(volume).unwrap();
        let mut label = file_entry(0, 0);
        label.attributes = 0x08;
        assert_eq!(
            provider.identify_root_entry(volume, mounted.generation, mounted.root, label),
            Err(Fat32ObjectIdentityError::InvalidEntry)
        );
    }

    #[test]
    fn canonical_lookup_transport_loads_root_and_returns_stable_object_identity() {
        use mrml_interface_storage_filesystem_v3::{
            decode_lookup_response, encode_lookup_request, BorrowedReadView,
        };

        let volume = OpaqueHandle::new(4, 7).unwrap();
        let session = BlockOpaqueHandle::new(9, 11).unwrap();
        let transport = FilesystemImageTransport {
            session,
            calls: [0; 8],
            count: 0,
        };
        let mut block_scratch = [0xaa; 4096];
        let backend =
            Fat32BlockMountBackend::new(block_binding(volume, session), transport, &mut block_scratch)
                .unwrap();
        let mut provider = Fat32MountedProvider::<_, 1, 4>::new(backend);
        let mounted = provider.mount(volume).unwrap();
        let mut directory_scratch = [0xbb; 4096];
        let mut lookup = Fat32LookupProvider::new(provider, &mut directory_scratch);
        let mut memory = *b"KERNEL.MRP";
        let request = encode_lookup_request(
            volume,
            mounted.generation,
            mounted.root,
            BorrowedReadView::within(0, memory.len() as u64, memory.len() as u64).unwrap(),
        )
        .unwrap();
        let first = FilesystemLookupTransport::lookup(&mut lookup, &request, &mut memory).unwrap();
        let second = FilesystemLookupTransport::lookup(&mut lookup, &request, &mut memory).unwrap();
        assert_eq!(decode_lookup_response(&first), Ok(Ok(1)));
        assert_eq!(decode_lookup_response(&second), Ok(Ok(1)));
        assert_eq!(memory, *b"KERNEL.MRP");
        let transport = lookup.into_provider().into_backend().into_transport();
        assert_eq!(directory_scratch, [0; 4096]);
        assert_eq!(
            &transport.calls[..transport.count],
            &[0, 4, 132, 260, 4, 132, 260]
        );
        assert_eq!(block_scratch, [0; 4096]);
    }

    #[test]
    fn canonical_lookup_transport_maps_not_found_and_stale_without_object_data() {
        use mrml_interface_storage_filesystem_v3::{
            decode_lookup_response, encode_lookup_request, BorrowedReadView,
        };

        let volume = OpaqueHandle::new(4, 7).unwrap();
        let session = BlockOpaqueHandle::new(9, 11).unwrap();
        let transport = FilesystemImageTransport {
            session,
            calls: [0; 8],
            count: 0,
        };
        let mut block_scratch = [0xaa; 4096];
        let backend =
            Fat32BlockMountBackend::new(block_binding(volume, session), transport, &mut block_scratch)
                .unwrap();
        let mut provider = Fat32MountedProvider::<_, 1, 4>::new(backend);
        let mounted = provider.mount(volume).unwrap();
        let mut directory_scratch = [0xbb; 4096];
        let mut lookup = Fat32LookupProvider::new(provider, &mut directory_scratch);
        let mut missing = *b"MISSING.MRP";
        let missing_request = encode_lookup_request(
            volume,
            mounted.generation,
            mounted.root,
            BorrowedReadView::within(0, missing.len() as u64, missing.len() as u64).unwrap(),
        )
        .unwrap();
        assert_eq!(
            decode_lookup_response(
                &FilesystemLookupTransport::lookup(&mut lookup, &missing_request, &mut missing)
                    .unwrap(),
            ),
            Ok(Err(LookupError::NotFound))
        );
        let calls_after_missing = lookup.provider.backend.transport.count;
        let mut name = *b"KERNEL.MRP";
        let stale_root = OpaqueHandle::new(mounted.root.index(), 2).unwrap();
        let stale_request = encode_lookup_request(
            volume,
            mounted.generation,
            stale_root,
            BorrowedReadView::within(0, name.len() as u64, name.len() as u64).unwrap(),
        )
        .unwrap();
        assert_eq!(
            decode_lookup_response(
                &FilesystemLookupTransport::lookup(&mut lookup, &stale_request, &mut name)
                    .unwrap(),
            ),
            Ok(Err(LookupError::StaleObject))
        );
        assert_eq!(lookup.provider.backend.transport.count, calls_after_missing);
        assert_eq!(directory_scratch, [0; 4096]);
    }

    #[test]
    fn canonical_lookup_transport_rejects_invalid_utf8_before_block_io() {
        use mrml_interface_storage_filesystem_v3::{encode_lookup_request, BorrowedReadView};

        let volume = OpaqueHandle::new(4, 7).unwrap();
        let session = BlockOpaqueHandle::new(9, 11).unwrap();
        let transport = FilesystemImageTransport {
            session,
            calls: [0; 8],
            count: 0,
        };
        let mut block_scratch = [0xaa; 4096];
        let backend =
            Fat32BlockMountBackend::new(block_binding(volume, session), transport, &mut block_scratch)
                .unwrap();
        let mut provider = Fat32MountedProvider::<_, 1, 4>::new(backend);
        let mounted = provider.mount(volume).unwrap();
        let mut directory_scratch = [0xbb; 4096];
        let mut lookup = Fat32LookupProvider::new(provider, &mut directory_scratch);
        let mut invalid = [0xff];
        let request = encode_lookup_request(
            volume,
            mounted.generation,
            mounted.root,
            BorrowedReadView::within(0, 1, 1).unwrap(),
        )
        .unwrap();
        assert_eq!(
            FilesystemLookupTransport::lookup(&mut lookup, &request, &mut invalid),
            Err(ProtocolError::InvalidRequest)
        );
        assert_eq!(lookup.provider.backend.transport.count, 1);
        assert_eq!(directory_scratch, [0; 4096]);
    }

    #[test]
    fn new_native_provider_rejects_old_handle_even_after_reopening_same_slot() {
        let volume = OpaqueHandle::new(4, 7).unwrap();
        let backend = || MountBackend {
            sector: boot_sector(),
            fail: false,
            requested: None,
            destination_was_zero: false,
        };
        let open_in = |generation| {
            let mut provider =
                Fat32MountedProvider::<_, 1, 1>::for_provider_generation(backend(), generation)
                    .unwrap();
            let mount = provider.mount(volume).unwrap();
            let object = provider
                .identify_root_entry(volume, mount.generation, mount.root, file_entry(5, 4096))
                .unwrap();
            let reservation = provider
                .reserve_open(volume, mount.generation, mount.root, object)
                .unwrap();
            let file = provider.activate_open(reservation).unwrap();
            (provider, mount, object, file)
        };
        let (_, first_mount, first_object, first_file) = open_in(5);
        let (mut successor, second_mount, second_object, second_file) = open_in(6);
        assert_ne!(first_mount.generation, second_mount.generation);
        assert_ne!(first_mount.root, second_mount.root);
        assert_ne!(first_object, second_object);
        assert_eq!(first_file.index(), second_file.index());
        assert_ne!(first_file.generation(), second_file.generation());
        assert_eq!(
            successor.open_entry(volume, second_mount.generation, first_file),
            Err(Fat32OpenError::StaleHandle),
        );
        assert!(
            successor
                .open_entry(volume, second_mount.generation, second_file)
                .is_ok()
        );
        successor.open[0].generation = successor.open[0].generation_limit;
        successor.open[0].retire();
        assert!(successor.open[0].retired);
        assert!(Fat32MountedProvider::<_, 1, 1>::for_provider_generation(backend(), 0).is_none());
        assert!(
            Fat32MountedProvider::<_, 1, 1>::for_provider_generation(backend(), 65536).is_none()
        );
    }

    #[test]
    fn canonical_open_transport_publishes_only_revocable_provider_handle() {
        use mrml_interface_storage_filesystem_v3::{
            decode_open_response, encode_open_request,
        };

        let volume = OpaqueHandle::new(4, 7).unwrap();
        let backend = MountBackend {
            sector: boot_sector(),
            fail: false,
            requested: None,
            destination_was_zero: false,
        };
        let mut provider = Fat32MountedProvider::<_, 1, 1>::new(backend);
        let mounted = provider.mount(volume).unwrap();
        let entry = file_entry(5, 4096);
        let object = provider
            .identify_root_entry(volume, mounted.generation, mounted.root, entry)
            .unwrap();
        let request = encode_open_request(
            volume,
            mounted.generation,
            mounted.root,
            object,
        )
        .unwrap();
        let response = FilesystemOpenTransport::open(&mut provider, &request).unwrap();
        let handle = decode_open_response(&response).unwrap().unwrap();
        assert_eq!(provider.open_entry(volume, mounted.generation, handle), Ok(entry));
        assert_ne!(u64::from(handle.index()), object);
        assert_eq!(
            decode_open_response(&FilesystemOpenTransport::open(&mut provider, &request).unwrap()),
            Ok(Err(OpenError::Capacity))
        );
        provider.close_open(handle).unwrap();
        let replacement = decode_open_response(
            &FilesystemOpenTransport::open(&mut provider, &request).unwrap(),
        )
        .unwrap()
        .unwrap();
        assert_ne!(replacement, handle);
        provider.unmount(volume, mounted.generation).unwrap();
        assert_eq!(
            decode_open_response(&FilesystemOpenTransport::open(&mut provider, &request).unwrap()),
            Ok(Err(OpenError::StaleObject))
        );
    }

    #[test]
    fn mounted_provider_validates_exact_volume_before_publishing_state() {
        let volume = OpaqueHandle::new(4, 7).unwrap();
        let backend = MountBackend {
            sector: boot_sector(),
            fail: false,
            requested: None,
            destination_was_zero: false,
        };
        let mut provider = Fat32MountedProvider::<_, 1>::new(backend);
        let mounted = provider.mount(volume).unwrap();
        assert_eq!(provider.backend.requested, Some(volume));
        assert!(provider.backend.destination_was_zero);
        assert_eq!(
            provider
                .geometry(volume, mounted.generation, mounted.root)
                .unwrap(),
            parse_fat32_boot_sector(&boot_sector()).unwrap()
        );
    }

    #[test]
    fn backend_and_parse_failures_publish_nothing_and_do_not_consume_generations() {
        let volume = OpaqueHandle::new(4, 7).unwrap();
        let backend = MountBackend {
            sector: [0; FAT32_BOOT_SECTOR_BYTES],
            fail: true,
            requested: None,
            destination_was_zero: false,
        };
        let mut provider = Fat32MountedProvider::<_, 1>::new(backend);
        assert_eq!(
            provider.mount(volume),
            Err(Fat32MountAdmissionError::Backend(9))
        );
        provider.backend_mut().fail = false;
        assert_eq!(
            provider.mount(volume),
            Err(Fat32MountAdmissionError::InvalidFilesystem(
                Fat32Error::InvalidJump
            ))
        );
        provider.backend_mut().sector = boot_sector();
        let mounted = provider.mount(volume).unwrap();
        assert_eq!(mounted.generation, 1);
        assert_eq!(mounted.root.generation(), 1);
    }

    #[test]
    fn provider_probe_uses_canonical_interface_bytes() {
        use mrml_interface_storage_filesystem_v3::{
            decode_probe_response, encode_probe_request, BorrowedReadView, OpaqueHandle,
        };

        let mut memory = [0; 520];
        memory[8..].copy_from_slice(&boot_sector());
        let request = encode_probe_request(
            OpaqueHandle::new(3, 7).unwrap(),
            BorrowedReadView::within(8, 512, 520).unwrap(),
        )
        .unwrap();
        assert_eq!(
            decode_probe_response(&Fat32Provider.probe(&request, &mut memory).unwrap()),
            Ok(Ok(100))
        );
    }

    #[test]
    fn provider_probe_distinguishes_invalid_call_from_unsupported_media() {
        use mrml_interface_storage_filesystem_v3::{
            decode_probe_response, encode_probe_request, BorrowedReadView, OpaqueHandle,
        };

        let volume = OpaqueHandle::new(3, 7).unwrap();
        let short =
            encode_probe_request(volume, BorrowedReadView::within(0, 511, 512).unwrap()).unwrap();
        let mut memory = [0; 512];
        assert_eq!(
            decode_probe_response(&Fat32Provider.probe(&short, &mut memory).unwrap()),
            Ok(Err(ProbeError::InvalidRequest))
        );
        let unsupported =
            encode_probe_request(volume, BorrowedReadView::within(0, 512, 512).unwrap()).unwrap();
        assert_eq!(
            decode_probe_response(&Fat32Provider.probe(&unsupported, &mut memory).unwrap()),
            Ok(Err(ProbeError::UnsupportedFilesystem))
        );
    }

    #[test]
    fn rejects_fat16_shapes_and_undersized_fat() {
        let mut fat16 = boot_sector();
        fat16[17..19].copy_from_slice(&512_u16.to_le_bytes());
        assert_eq!(parse_fat32_boot_sector(&fat16), Err(Fat32Error::NotFat32));

        let mut small = boot_sector();
        small[36..40].copy_from_slice(&1_u32.to_le_bytes());
        assert_eq!(
            parse_fat32_boot_sector(&small),
            Err(Fat32Error::FatTooSmall)
        );
    }

    #[test]
    fn rejects_reserved_extent_root_and_arithmetic_boundaries() {
        let mut reserved = boot_sector();
        reserved[48..50].copy_from_slice(&32_u16.to_le_bytes());
        assert_eq!(
            parse_fat32_boot_sector(&reserved),
            Err(Fat32Error::InvalidReservedArea)
        );

        let mut root = boot_sector();
        root[44..48].copy_from_slice(&200_000_u32.to_le_bytes());
        assert_eq!(
            parse_fat32_boot_sector(&root),
            Err(Fat32Error::InvalidRootCluster)
        );

        let mut extent = boot_sector();
        extent[32..36].copy_from_slice(&100_u32.to_le_bytes());
        assert_eq!(
            parse_fat32_boot_sector(&extent),
            Err(Fat32Error::InvalidExtent)
        );
    }

    #[test]
    fn rejects_noncanonical_sector_cluster_and_signature_fields() {
        for mutate in [
            |sector: &mut [u8; 512]| sector[0] = 0,
            |sector: &mut [u8; 512]| sector[11..13].copy_from_slice(&768_u16.to_le_bytes()),
            |sector: &mut [u8; 512]| sector[13] = 3,
            |sector: &mut [u8; 512]| sector[510] = 0,
        ] {
            assert!(
                parse_fat32_boot_sector(&{
                    let mut sector = boot_sector();
                    mutate(&mut sector);
                    sector
                })
                .is_err()
            );
        }
    }

    #[test]
    fn parses_fs_info_only_at_the_boot_bound_reserved_sector() {
        let geometry = parse_fat32_boot_sector(&boot_sector()).unwrap();
        assert_eq!(
            parse_fat32_fs_info(geometry, 1, &fs_info()),
            Ok(Fat32FsInfo {
                free_cluster_count: Some(1000),
                next_free_cluster: Some(3),
            })
        );
        assert_eq!(
            parse_fat32_fs_info(geometry, 2, &fs_info()),
            Err(Fat32Error::WrongFsInfoSector)
        );
    }

    #[test]
    fn accepts_unknown_hints_but_rejects_out_of_range_values() {
        let geometry = parse_fat32_boot_sector(&boot_sector()).unwrap();
        let mut unknown = fs_info();
        unknown[488..496].fill(0xff);
        assert_eq!(
            parse_fat32_fs_info(geometry, 1, &unknown),
            Ok(Fat32FsInfo {
                free_cluster_count: None,
                next_free_cluster: None,
            })
        );
        let mut invalid = fs_info();
        invalid[488..492].copy_from_slice(&(geometry.cluster_count + 1).to_le_bytes());
        assert_eq!(
            parse_fat32_fs_info(geometry, 1, &invalid),
            Err(Fat32Error::InvalidFsInfoHint)
        );
        invalid = fs_info();
        invalid[492..496].copy_from_slice(&1_u32.to_le_bytes());
        assert_eq!(
            parse_fat32_fs_info(geometry, 1, &invalid),
            Err(Fat32Error::InvalidFsInfoHint)
        );
    }

    #[test]
    fn rejects_each_fs_info_signature_independently() {
        let geometry = parse_fat32_boot_sector(&boot_sector()).unwrap();
        for offset in [0, 484, 508] {
            let mut sector = fs_info();
            sector[offset] ^= 1;
            assert_eq!(
                parse_fat32_fs_info(geometry, 1, &sector),
                Err(Fat32Error::InvalidFsInfoSignature)
            );
        }
    }

    struct Reader {
        entries: [[u32; 8]; 2],
        reads: [usize; 2],
    }

    impl Fat32EntryReader for Reader {
        fn read_entry(&mut self, fat_index: u8, cluster: u32) -> Result<u32, ()> {
            let fat = usize::from(fat_index);
            let cluster = usize::try_from(cluster).map_err(|_| ())?;
            self.reads[fat] += 1;
            self.entries
                .get(fat)
                .and_then(|entries| entries.get(cluster))
                .copied()
                .ok_or(())
        }
    }

    fn chain_reader() -> Reader {
        let mut entries = [[0; 8]; 2];
        for fat in &mut entries {
            fat[2] = 3;
            fat[3] = 4;
            fat[4] = 0x0fff_ffff;
        }
        Reader {
            entries,
            reads: [0; 2],
        }
    }

    struct DirectoryReader {
        fat: Reader,
        fail_cluster: Option<u32>,
        cluster_reads: [u8; 8],
    }

    impl Fat32EntryReader for DirectoryReader {
        fn read_entry(&mut self, fat_index: u8, cluster: u32) -> Result<u32, ()> {
            self.fat.read_entry(fat_index, cluster)
        }
    }

    impl Fat32ClusterReader for DirectoryReader {
        fn read_cluster(&mut self, cluster: u32, destination: &mut [u8]) -> Result<(), ()> {
            let index = usize::try_from(cluster).map_err(|_| ())?;
            *self.cluster_reads.get_mut(index).ok_or(())? += 1;
            if self.fail_cluster == Some(cluster) {
                destination.fill(0xcc);
                return Err(());
            }
            destination.fill(0);
            destination[..32].copy_from_slice(&short_entry(b"RECOVERYMRP", 0x20, 5, 1));
            Ok(())
        }
    }

    struct ClusterReader {
        fail_cluster: Option<u32>,
        reads: [u8; 8],
    }

    impl Fat32ClusterReader for ClusterReader {
        fn read_cluster(&mut self, cluster: u32, destination: &mut [u8]) -> Result<(), ()> {
            let index = usize::try_from(cluster).map_err(|_| ())?;
            *self.reads.get_mut(index).ok_or(())? += 1;
            if self.fail_cluster == Some(cluster) {
                destination.fill(0xcc);
                return Err(());
            }
            for (offset, byte) in destination.iter_mut().enumerate() {
                *byte = cluster.wrapping_mul(17).wrapping_add(offset as u32) as u8;
            }
            Ok(())
        }
    }

    fn file_entry(first_cluster: u32, file_size: u32) -> Fat32ShortDirectoryEntry {
        Fat32ShortDirectoryEntry {
            short_name: *b"PAYLOAD BIN",
            long_name: None,
            attributes: 0x20,
            first_cluster,
            file_size,
        }
    }

    #[test]
    fn reads_bounded_chain_only_when_mirrored_fats_agree() {
        let geometry = parse_fat32_boot_sector(&boot_sector()).unwrap();
        let mut reader = chain_reader();
        let chain = read_fat32_cluster_chain::<4, _>(geometry, 2, &mut reader).unwrap();
        assert_eq!(chain.clusters(), &[2, 3, 4]);
        assert_eq!(reader.reads, [3, 3]);

        reader = chain_reader();
        reader.entries[1][3] = 5;
        assert_eq!(
            read_fat32_cluster_chain::<4, _>(geometry, 2, &mut reader),
            Err(Fat32Error::MirroredFatMismatch)
        );
    }

    #[test]
    fn directory_loader_stops_at_end_marker_and_erases_cluster_scratch() {
        let geometry = parse_fat32_boot_sector(&boot_sector()).unwrap();
        let mut reader = DirectoryReader {
            fat: chain_reader(),
            fail_cluster: None,
            cluster_reads: [0; 8],
        };
        let mut scratch = [0xaa; 4096];
        let directory =
            load_fat32_directory::<4, 2, _>(geometry, 2, &mut reader, &mut scratch).unwrap();
        assert_eq!(directory.entries().len(), 1);
        assert_eq!(directory.entries()[0].short_name, *b"RECOVERYMRP");
        assert!(directory.end_of_directory);
        assert_eq!(reader.cluster_reads, [0, 0, 1, 0, 0, 0, 0, 0]);
        assert_eq!(scratch, [0; 4096]);
    }

    #[test]
    fn directory_loader_erases_scratch_and_publishes_nothing_after_read_failure() {
        let geometry = parse_fat32_boot_sector(&boot_sector()).unwrap();
        let mut reader = DirectoryReader {
            fat: chain_reader(),
            fail_cluster: Some(2),
            cluster_reads: [0; 8],
        };
        let mut scratch = [0xaa; 4096];
        assert_eq!(
            load_fat32_directory::<4, 2, _>(geometry, 2, &mut reader, &mut scratch),
            Err(Fat32Error::DirectoryRead)
        );
        assert_eq!(scratch, [0; 4096]);
    }

    #[test]
    fn directory_loader_rejects_chain_and_scratch_capacity_before_cluster_io() {
        let geometry = parse_fat32_boot_sector(&boot_sector()).unwrap();
        let mut reader = DirectoryReader {
            fat: chain_reader(),
            fail_cluster: None,
            cluster_reads: [0; 8],
        };
        let mut short = [0xaa; 512];
        assert_eq!(
            load_fat32_directory::<4, 2, _>(geometry, 2, &mut reader, &mut short),
            Err(Fat32Error::InvalidDirectoryExtent)
        );
        assert_eq!(short, [0; 512]);
        let mut scratch = [0xaa; 4096];
        assert_eq!(
            load_fat32_directory::<2, 2, _>(geometry, 2, &mut reader, &mut scratch),
            Err(Fat32Error::ChainCapacity)
        );
        assert_eq!(reader.cluster_reads, [0; 8]);
        assert_eq!(scratch, [0; 4096]);
    }

    #[test]
    fn validated_active_fat_disables_mirror_reads() {
        let mut sector = boot_sector();
        sector[40..42].copy_from_slice(&0x0081_u16.to_le_bytes());
        let geometry = parse_fat32_boot_sector(&sector).unwrap();
        assert_eq!(
            (geometry.mirroring_enabled, geometry.active_fat),
            (false, 1)
        );
        let mut reader = chain_reader();
        reader.entries[0][2] = 0;
        assert_eq!(
            read_fat32_cluster_chain::<4, _>(geometry, 2, &mut reader)
                .unwrap()
                .clusters(),
            &[2, 3, 4]
        );
        assert_eq!(reader.reads, [0, 3]);
    }

    #[test]
    fn rejects_cycles_bad_free_reserved_and_capacity_exhaustion() {
        let geometry = parse_fat32_boot_sector(&boot_sector()).unwrap();
        for (entry, error) in [
            (0, Fat32Error::FreeClusterInChain),
            (1, Fat32Error::ReservedClusterInChain),
            (0x0fff_fff7, Fat32Error::BadCluster),
        ] {
            let mut reader = chain_reader();
            reader.entries[0][2] = entry;
            reader.entries[1][2] = entry;
            assert_eq!(
                read_fat32_cluster_chain::<4, _>(geometry, 2, &mut reader),
                Err(error)
            );
        }
        let mut reader = chain_reader();
        reader.entries[0][4] = 2;
        reader.entries[1][4] = 2;
        assert_eq!(
            read_fat32_cluster_chain::<4, _>(geometry, 2, &mut reader),
            Err(Fat32Error::ClusterCycle)
        );
        let mut reader = chain_reader();
        assert_eq!(
            read_fat32_cluster_chain::<2, _>(geometry, 2, &mut reader),
            Err(Fat32Error::ChainCapacity)
        );
    }

    #[test]
    fn rejects_reserved_active_fat_selection() {
        for flags in [0x0001_u16, 0x0082, 0x0100] {
            let mut sector = boot_sector();
            sector[40..42].copy_from_slice(&flags.to_le_bytes());
            assert_eq!(
                parse_fat32_boot_sector(&sector),
                Err(Fat32Error::InvalidFatSelection)
            );
        }
    }

    #[test]
    fn parses_bounded_short_file_directory_and_end_marker() {
        let geometry = parse_fat32_boot_sector(&boot_sector()).unwrap();
        let mut bytes = [0; 96];
        bytes[..32].copy_from_slice(&short_entry(b"KERNEL  MRP", 0x20, 5, 4096));
        bytes[32..64].copy_from_slice(&short_entry(b"SYSTEM     ", 0x10, 6, 0));
        let batch = parse_fat32_short_directory::<4>(geometry, &bytes).unwrap();
        assert!(batch.end_of_directory);
        assert_eq!(batch.entries().len(), 2);
        assert_eq!(batch.entries()[0].short_name, *b"KERNEL  MRP");
        assert_eq!(
            (
                batch.entries()[0].first_cluster,
                batch.entries()[0].file_size
            ),
            (5, 4096)
        );
        assert!(batch.entries()[1].is_directory());
    }

    #[test]
    fn lookup_is_bounded_non_authorizing_and_rejects_ambiguous_aliases() {
        let mut long_units = [0; 255];
        let long_name = ascii_utf16(b"Accessible notes.txt");
        long_units[..long_name.len()].copy_from_slice(&long_name);
        let file = Fat32ShortDirectoryEntry {
            short_name: *b"ACCESS~1TXT",
            long_name: Some(Fat32LongName {
                utf16: long_units,
                length: long_name.len() as u8,
            }),
            attributes: 0x20,
            first_cluster: 8,
            file_size: 20,
        };
        let label = Fat32ShortDirectoryEntry {
            short_name: *b"ACCESS~1TXT",
            long_name: None,
            attributes: 0x08,
            first_cluster: 0,
            file_size: 0,
        };
        let mut directory = Fat32DirectoryBatch::<3>::new();
        directory.entries[0] = file;
        directory.entries[1] = label;
        directory.length = 2;

        assert_eq!(
            lookup_fat32_directory_entry(&directory, &ascii_utf16(b"accessible NOTES.txt")),
            Ok(file)
        );
        assert_eq!(
            lookup_fat32_directory_entry(&directory, &ascii_utf16(b"access~1.txt")),
            Ok(file)
        );
        assert_eq!(
            lookup_fat32_directory_entry(&directory, &ascii_utf16(b"missing.txt")),
            Err(Fat32Error::LookupNotFound)
        );
        assert_eq!(
            lookup_fat32_directory_entry(&directory, &ascii_utf16(b"bad/name")),
            Err(Fat32Error::InvalidLookupName)
        );

        directory.entries[2] = file;
        directory.length = 3;
        assert_eq!(
            lookup_fat32_directory_entry(&directory, &ascii_utf16(b"ACCESS~1.TXT")),
            Err(Fat32Error::AmbiguousLookup)
        );
    }

    #[test]
    fn skips_deleted_entries_and_maps_first_byte_escape() {
        let geometry = parse_fat32_boot_sector(&boot_sector()).unwrap();
        let mut bytes = [0; 64];
        bytes[0] = 0xe5;
        bytes[32..].copy_from_slice(&short_entry(
            &[
                0x05, b'I', b'L', b'E', b' ', b' ', b' ', b' ', b'B', b'I', b'N',
            ],
            0x20,
            7,
            1,
        ));
        let batch = parse_fat32_short_directory::<1>(geometry, &bytes).unwrap();
        assert!(!batch.end_of_directory);
        assert_eq!(batch.entries()[0].short_name[0], 0xe5);
    }

    #[test]
    fn parses_checked_long_name_and_rejects_exhausted_output_capacity() {
        let geometry = parse_fat32_boot_sector(&boot_sector()).unwrap();
        let short_name = *b"LONGNA~1MRP";
        let checksum = short_name_checksum(&short_name);
        let mut units = [0xffff; 13];
        for (target, source) in units.iter_mut().zip("Long name.mrp".encode_utf16()) {
            *target = source;
        }
        let mut named = [0; 96];
        named[..32].copy_from_slice(&long_entry(1, true, checksum, &units));
        named[32..64].copy_from_slice(&short_entry(&short_name, 0x20, 5, 1));
        let parsed = parse_fat32_short_directory::<2>(geometry, &named).unwrap();
        assert_eq!(
            parsed.entries()[0].long_name.unwrap().utf16(),
            &ascii_utf16(b"Long name.mrp")
        );
        let mut bytes = [0; 64];
        bytes[..32].copy_from_slice(&short_entry(b"FIRST   BIN", 0x20, 5, 1));
        bytes[32..].copy_from_slice(&short_entry(b"SECOND  BIN", 0x20, 6, 1));
        assert_eq!(
            parse_fat32_short_directory::<1>(geometry, &bytes),
            Err(Fat32Error::DirectoryCapacity)
        );
    }

    #[test]
    fn rejects_invalid_short_entry_shapes_and_extents() {
        let geometry = parse_fat32_boot_sector(&boot_sector()).unwrap();
        for entry in [
            short_entry(b"BAD     BIN", 0xc0, 5, 1),
            short_entry(b"BAD     BIN", 0x10, 5, 1),
            short_entry(b"BAD     BIN", 0x20, 0, 1),
            short_entry(b"BAD?    BIN", 0x20, 5, 1),
        ] {
            assert_eq!(
                parse_fat32_short_directory::<1>(geometry, &entry),
                Err(Fat32Error::InvalidDirectoryEntry)
            );
        }
        assert_eq!(
            parse_fat32_short_directory::<1>(geometry, &[0; 31]),
            Err(Fat32Error::InvalidDirectoryExtent)
        );
    }

    #[test]
    fn composes_short_directory_across_cluster_extents() {
        let geometry = parse_fat32_boot_sector(&boot_sector()).unwrap();
        let first = short_entry(b"FIRST   BIN", 0x20, 5, 1);
        let mut second = [0; 64];
        second[..32].copy_from_slice(&short_entry(b"SECOND  BIN", 0x20, 6, 2));
        let mut directory = Fat32DirectoryBatch::<3>::new();
        append_fat32_short_directory(geometry, &mut directory, &first).unwrap();
        assert!(!directory.end_of_directory);
        append_fat32_short_directory(geometry, &mut directory, &second).unwrap();
        assert!(directory.end_of_directory);
        assert_eq!(directory.entries().len(), 2);
        assert_eq!(directory.entries()[1].short_name, *b"SECOND  BIN");
    }

    #[test]
    fn rejects_extent_after_directory_end() {
        let geometry = parse_fat32_boot_sector(&boot_sector()).unwrap();
        let mut directory = parse_fat32_short_directory::<1>(geometry, &[0; 32]).unwrap();
        assert_eq!(
            append_fat32_short_directory(geometry, &mut directory, &[0; 32]),
            Err(Fat32Error::DirectoryAlreadyEnded)
        );
    }

    #[test]
    fn failed_extent_append_is_atomic() {
        let geometry = parse_fat32_boot_sector(&boot_sector()).unwrap();
        let mut directory = Fat32DirectoryBatch::<2>::new();
        let first = short_entry(b"FIRST   BIN", 0x20, 5, 1);
        append_fat32_short_directory(geometry, &mut directory, &first).unwrap();
        let before = directory;
        let mut invalid = [0; 64];
        invalid[..32].copy_from_slice(&short_entry(b"SECOND  BIN", 0x20, 6, 2));
        invalid[32..].copy_from_slice(&short_entry(b"BAD?    BIN", 0x20, 7, 3));
        assert_eq!(
            append_fat32_short_directory(geometry, &mut directory, &invalid),
            Err(Fat32Error::InvalidDirectoryEntry)
        );
        assert_eq!(directory, before);
    }

    #[test]
    fn composes_long_name_sequence_across_cluster_extents() {
        let geometry = parse_fat32_boot_sector(&boot_sector()).unwrap();
        let short_name = *b"ACCESS~1TXT";
        let checksum = short_name_checksum(&short_name);
        let name = ascii_utf16(b"Accessible notes.txt");
        let mut first = [0; 32];
        first.copy_from_slice(&long_entry(2, true, checksum, &name[13..]));
        let mut second = [0; 96];
        second[..32].copy_from_slice(&long_entry(1, false, checksum, &name[..13]));
        second[32..64].copy_from_slice(&short_entry(&short_name, 0x20, 8, 20));
        let mut directory = Fat32DirectoryBatch::<2>::new();
        append_fat32_short_directory(geometry, &mut directory, &first).unwrap();
        append_fat32_short_directory(geometry, &mut directory, &second).unwrap();
        assert_eq!(directory.entries()[0].long_name.unwrap().utf16(), &name);
    }

    #[test]
    fn rejects_wrong_long_name_order_checksum_and_reserved_fields_atomically() {
        let geometry = parse_fat32_boot_sector(&boot_sector()).unwrap();
        let short_name = *b"INVALID TXT";
        let checksum = short_name_checksum(&short_name);
        let units = ascii_utf16(b"Invalid sequence");
        let mut directory = Fat32DirectoryBatch::<2>::new();
        let before = directory;
        let wrong_order = long_entry(1, false, checksum, &units[..13]);
        assert_eq!(
            append_fat32_short_directory(geometry, &mut directory, &wrong_order),
            Err(Fat32Error::InvalidLongNameSequence)
        );
        assert_eq!(directory, before);

        let mut wrong_checksum = [0; 64];
        wrong_checksum[..32].copy_from_slice(&long_entry(
            1,
            true,
            checksum.wrapping_add(1),
            &units[..13],
        ));
        wrong_checksum[32..].copy_from_slice(&short_entry(&short_name, 0x20, 5, 1));
        assert_eq!(
            append_fat32_short_directory(geometry, &mut directory, &wrong_checksum),
            Err(Fat32Error::InvalidLongNameSequence)
        );
        assert_eq!(directory, before);

        let mut reserved = long_entry(1, true, checksum, &units[..13]);
        reserved[26] = 1;
        assert_eq!(
            append_fat32_short_directory(geometry, &mut directory, &reserved),
            Err(Fat32Error::InvalidLongNameSequence)
        );
        assert_eq!(directory, before);
    }

    #[test]
    fn rejects_invalid_long_name_encoding_and_checksum() {
        let geometry = parse_fat32_boot_sector(&boot_sector()).unwrap();
        let short_name = *b"INVALID TXT";
        let checksum = short_name_checksum(&short_name);
        for units in [
            [
                0xd800, 0, 0xffff, 0xffff, 0xffff, 0xffff, 0xffff, 0xffff, 0xffff, 0xffff, 0xffff,
                0xffff, 0xffff,
            ],
            [
                b'B' as u16,
                b'a' as u16,
                b'd' as u16,
                b'/' as u16,
                0,
                0xffff,
                0xffff,
                0xffff,
                0xffff,
                0xffff,
                0xffff,
                0xffff,
                0xffff,
            ],
        ] {
            let mut bytes = [0; 64];
            bytes[..32].copy_from_slice(&long_entry(1, true, checksum, &units));
            bytes[32..].copy_from_slice(&short_entry(&short_name, 0x20, 5, 1));
            assert_eq!(
                parse_fat32_short_directory::<1>(geometry, &bytes),
                Err(Fat32Error::InvalidLongNameEncoding)
            );
        }
        let units = ascii_utf16(b"Checksum");
        let mut bytes = [0; 64];
        bytes[..32].copy_from_slice(&long_entry(1, true, checksum.wrapping_add(1), &units));
        bytes[32..].copy_from_slice(&short_entry(&short_name, 0x20, 5, 1));
        assert_eq!(
            parse_fat32_short_directory::<1>(geometry, &bytes),
            Err(Fat32Error::InvalidLongNameSequence)
        );
    }

    #[test]
    fn reads_atomic_file_range_across_validated_clusters() {
        let geometry = parse_fat32_boot_sector(&boot_sector()).unwrap();
        let mut fat = chain_reader();
        let chain = read_fat32_cluster_chain::<4, _>(geometry, 2, &mut fat).unwrap();
        let mut reader = ClusterReader {
            fail_cluster: None,
            reads: [0; 8],
        };
        let mut output = [0xaa; 20];
        let mut staging = [0xbb; 20];
        let mut scratch = [0xdd; 4096];
        read_fat32_file_range(
            geometry,
            file_entry(2, 9000),
            Some(&chain),
            4090,
            &mut output,
            &mut staging,
            &mut scratch,
            &mut reader,
        )
        .unwrap();
        for (index, &byte) in output.iter().enumerate() {
            let (cluster, offset) = if index < 6 {
                (2_u32, 4090 + index)
            } else {
                (3_u32, index - 6)
            };
            assert_eq!(
                byte,
                cluster.wrapping_mul(17).wrapping_add(offset as u32) as u8
            );
        }
        assert_eq!(reader.reads, [0, 0, 1, 1, 0, 0, 0, 0]);
        assert_eq!(staging, [0; 20]);
        assert_eq!(scratch, [0; 4096]);
    }

    #[test]
    fn failed_cluster_read_preserves_output_and_clears_temporaries() {
        let geometry = parse_fat32_boot_sector(&boot_sector()).unwrap();
        let mut fat = chain_reader();
        let chain = read_fat32_cluster_chain::<4, _>(geometry, 2, &mut fat).unwrap();
        let mut reader = ClusterReader {
            fail_cluster: Some(3),
            reads: [0; 8],
        };
        let mut output = [0xaa; 20];
        let mut staging = [0xbb; 20];
        let mut scratch = [0xdd; 4096];
        assert_eq!(
            read_fat32_file_range(
                geometry,
                file_entry(2, 9000),
                Some(&chain),
                4090,
                &mut output,
                &mut staging,
                &mut scratch,
                &mut reader,
            ),
            Err(Fat32Error::FileRead)
        );
        assert_eq!(output, [0xaa; 20]);
        assert_eq!(staging, [0; 20]);
        assert_eq!(scratch, [0; 4096]);
    }

    #[test]
    fn rejects_file_range_entry_and_buffer_mismatch_before_io() {
        let geometry = parse_fat32_boot_sector(&boot_sector()).unwrap();
        let mut fat = chain_reader();
        let chain = read_fat32_cluster_chain::<4, _>(geometry, 2, &mut fat).unwrap();
        let mut reader = ClusterReader {
            fail_cluster: None,
            reads: [0; 8],
        };
        let mut output = [0xaa; 2];
        let mut staging = [0xbb; 2];
        let mut scratch = [0xdd; 4096];
        assert_eq!(
            read_fat32_file_range(
                geometry,
                file_entry(2, 9000),
                Some(&chain),
                8999,
                &mut output,
                &mut staging,
                &mut scratch,
                &mut reader,
            ),
            Err(Fat32Error::InvalidFileRange)
        );
        let mut directory = file_entry(2, 9000);
        directory.attributes = 0x10;
        assert_eq!(
            read_fat32_file_range(
                geometry,
                directory,
                Some(&chain),
                0,
                &mut output,
                &mut staging,
                &mut scratch,
                &mut reader,
            ),
            Err(Fat32Error::InvalidFileEntry)
        );
        let mut short_scratch = [0; 512];
        assert_eq!(
            read_fat32_file_range(
                geometry,
                file_entry(2, 9000),
                Some(&chain),
                0,
                &mut output,
                &mut staging,
                &mut short_scratch,
                &mut reader,
            ),
            Err(Fat32Error::InvalidReadBuffers)
        );
        assert_eq!(reader.reads, [0; 8]);
    }

    #[test]
    fn accepts_only_canonical_empty_file_without_a_chain() {
        let geometry = parse_fat32_boot_sector(&boot_sector()).unwrap();
        let mut reader = ClusterReader {
            fail_cluster: None,
            reads: [0; 8],
        };
        let mut output = [];
        let mut staging = [];
        let mut scratch = [0xdd; 4096];
        assert_eq!(
            read_fat32_file_range::<1, _>(
                geometry,
                file_entry(0, 0),
                None,
                0,
                &mut output,
                &mut staging,
                &mut scratch,
                &mut reader,
            ),
            Ok(())
        );
        assert_eq!(scratch, [0; 4096]);
        assert_eq!(reader.reads, [0; 8]);
    }

    #[test]
    fn rejects_file_chain_with_trailing_allocated_clusters() {
        let geometry = parse_fat32_boot_sector(&boot_sector()).unwrap();
        let mut fat = chain_reader();
        let chain = read_fat32_cluster_chain::<4, _>(geometry, 2, &mut fat).unwrap();
        let mut reader = ClusterReader {
            fail_cluster: None,
            reads: [0; 8],
        };
        let mut output = [0; 1];
        let mut staging = [0; 1];
        let mut scratch = [0; 4096];
        assert_eq!(
            read_fat32_file_range(
                geometry,
                file_entry(2, 4096),
                Some(&chain),
                0,
                &mut output,
                &mut staging,
                &mut scratch,
                &mut reader,
            ),
            Err(Fat32Error::InvalidFileChain)
        );
        assert_eq!(reader.reads, [0; 8]);
    }
}
