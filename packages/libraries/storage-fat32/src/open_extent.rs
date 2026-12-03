//! Read-only allocation inspection for one already-open root file.
//! A block-read session alone cannot lock allocation or identify a controller
//! medium generation. The result is partition-relative metadata. A writer
//! must perform this inspection inside the owner's retained media lease.
use super::*;
use core::{num::NonZeroU64, ops::Range};
use mrml_interface_storage_block_provider_v1 as block;

#[cfg(test)]
#[path = "open_extent_tests.rs"]
mod tests;
use mrml_interface_storage_filesystem_v3::WriteRequest;

#[derive(Debug, Eq, PartialEq)]
pub enum ExtentInspectionError {
    Open(Fat32OpenError),
    Mount(Fat32MountAdmissionError<Fat32BlockMountError>),
    Read(Fat32BlockMountError),
    Medium,
    Changed,
    Unsupported,
    InvalidRange,
    Allocation,
}

#[derive(Debug, Eq, PartialEq)]
pub enum OpenUpdateError<E> {
    Input,
    Inspection(ExtentInspectionError),
    Update(E),
}

#[derive(Debug, Eq, PartialEq)]
pub struct OpenFileExtent<'a> {
    registered_medium: &'a block::BlockProviderDevice,
    volume: OpaqueHandle,
    mount_generation: u64,
    object: u64,
    file: OpaqueHandle,
    partition_sector: u32,
    sector_bytes: Range<usize>,
}

impl OpenFileExtent<'_> {
    pub fn volume(&self) -> OpaqueHandle {
        self.volume
    }
    pub fn mount_generation(&self) -> u64 {
        self.mount_generation
    }
    pub fn object(&self) -> u64 {
        self.object
    }
    pub fn file(&self) -> OpaqueHandle {
        self.file
    }
    pub fn session(&self) -> BlockOpaqueHandle {
        self.registered_medium.session
    }
    pub fn media_generation(&self) -> u64 {
        self.registered_medium.media_generation
    }
    pub fn partition_sector(&self) -> u32 {
        self.partition_sector
    }
    pub fn sector_bytes(&self) -> Range<usize> {
        self.sector_bytes.clone()
    }
}

/// File range and medium observed at mount. Only the controller can establish
/// that this registration is still current under exclusive custody.
pub(super) struct RegisteredOpenWrite<'a> {
    record: Fat32OpenRecord,
    geometry: Fat32Geometry,
    device: &'a block::BlockProviderDevice,
    bytes: Range<u64>,
}

impl<const N: usize> Fat32MountTable<N> {
    pub(super) fn registered_open_write(
        &self,
        slots: &[Fat32OpenSlot],
        request: &WriteRequest,
    ) -> Result<RegisteredOpenWrite<'_>, ExtentInspectionError> {
        use ExtentInspectionError::*;
        let (record, mount) = self
            .mounted_open(slots, request.volume, request.generation, request.file)
            .map_err(Open)?;
        let device = mount.registered_medium.as_ref().ok_or(Medium)?;
        let end = request
            .offset
            .checked_add(request.input.length())
            .filter(|&end| end <= u64::from(record.entry.file_size) && end > request.offset)
            .ok_or(InvalidRange)?;
        Ok(RegisteredOpenWrite {
            record,
            geometry: mount.geometry,
            device,
            bytes: request.offset..end,
        })
    }
}

pub(super) fn single_registration(
    transport: &mut impl block::BlockProviderTransport,
) -> Result<block::BlockProviderDevice, ExtentInspectionError> {
    use ExtentInspectionError::Medium;
    const BYTES: usize =
        block::BLOCK_DEVICE_CATALOG_HEADER_BYTES + block::BLOCK_DEVICE_CATALOG_RECORD_BYTES;
    let mut catalog = [0; BYTES];
    let view = block::BorrowedWriteView::within(0, BYTES as u64, BYTES as u64).ok_or(Medium)?;
    let wire = block::encode_enumerate_request(view).map_err(|_| Medium)?;
    let reply = transport
        .enumerate(&wire, &mut catalog)
        .map_err(|_| Medium)?;
    if block::decode_enumerate_response(&reply, BYTES as u64) != Ok(Ok(BYTES as u64)) {
        return Err(Medium);
    }
    block::decode_block_device_catalog_record(&catalog, 0).map_err(|_| Medium)
}

impl<T: block::BlockProviderTransport> Fat32BlockMountBackend<'_, T> {
    // Only a dedicated single-session endpoint is supported. Enumerate through
    // the very transport that serves this mount's reads.
    fn registered_medium(&mut self) -> Result<block::BlockProviderDevice, ExtentInspectionError> {
        use ExtentInspectionError::Medium;
        let device = single_registration(&mut self.transport)?;
        if device.session != self.binding.session
            || device.logical_block_bytes != self.binding.logical_block_bytes
        {
            return Err(Medium);
        }
        Ok(device)
    }
}

impl<T: BlockProviderReadTransport + block::BlockProviderTransport, const N: usize, const O: usize>
    Fat32MountedProvider<Fat32BlockMountBackend<'_, T>, N, O>
{
    /// Register the original single-session medium while admitting the mount.
    /// Existing read-only mounts cannot acquire this association retroactively.
    pub fn mount_for_extent_inspection(
        &mut self,
        volume: OpaqueHandle,
        expected_generation: NonZeroU64,
    ) -> Result<MountResponse, ExtentInspectionError> {
        use ExtentInspectionError::*;
        let device = self.backend.registered_medium()?;
        if device.media_generation != expected_generation.get() {
            return Err(Medium);
        }
        let geometry = self.read_mount_geometry(volume).map_err(Mount)?;
        let capacity = device
            .logical_block_count
            .checked_mul(u64::from(device.logical_block_bytes))
            .ok_or(Medium)?;
        if u64::from(geometry.total_sectors) * u64::from(geometry.bytes_per_sector) > capacity
            || self.backend.registered_medium()? != device
        {
            return Err(Medium);
        }
        self.mounts
            .mount_with_medium(volume, geometry, Some(device))
            .map_err(|e| Mount(Fat32MountAdmissionError::Lifecycle(e)))
    }

    /// Accept only a one-sector file and root on a clean, mirrored FAT32 volume.
    /// Reread through the block session retained at mount. Neither the extent,
    /// the directory entry, nor FAT contents may be supplied by the requester.
    pub fn inspect_open_extent(
        &mut self,
        request: &WriteRequest,
        expected_media_generation: NonZeroU64,
    ) -> Result<OpenFileExtent<'_>, ExtentInspectionError> {
        self.inspect_with_transport(request, expected_media_generation)
            .map(|(extent, _)| extent)
    }

    /// Commit only the inspected file bytes using the original exclusive
    /// backend. The result borrows that backend through verified completion.
    /// The enclosing controller reservation must enforce the live file grant.
    pub fn replace_inspected_open(
        &mut self,
        request: &WriteRequest,
        expected_media_generation: NonZeroU64,
        expected: &[u8],
        input_memory: &[u8],
    ) -> Result<T::Completion<'_>, OpenUpdateError<T::Error>>
    where
        T: block::ExclusivePartitionUpdate,
    {
        let start = usize::try_from(request.input.offset()).map_err(|_| OpenUpdateError::Input)?;
        let length = usize::try_from(request.input.length()).map_err(|_| OpenUpdateError::Input)?;
        let end = start.checked_add(length).ok_or(OpenUpdateError::Input)?;
        let replacement = input_memory.get(start..end).ok_or(OpenUpdateError::Input)?;
        if expected.len() != length || length == 0 {
            return Err(OpenUpdateError::Input);
        }
        let (extent, transport) = self
            .inspect_with_transport(request, expected_media_generation)
            .map_err(OpenUpdateError::Inspection)?;
        transport
            .replace_once(
                extent.partition_sector,
                extent.sector_bytes,
                expected,
                replacement,
            )
            .map_err(OpenUpdateError::Update)
    }

    fn inspect_with_transport(
        &mut self,
        request: &WriteRequest,
        expected_media_generation: NonZeroU64,
    ) -> Result<(OpenFileExtent<'_>, &mut T), ExtentInspectionError> {
        use ExtentInspectionError::*;
        let target = self.mounts.registered_open_write(&self.open, request)?;
        let record = target.record;
        let geometry = target.geometry;
        let entry = record.entry;
        if geometry.bytes_per_sector != 512
            || geometry.sectors_per_cluster != 1
            || geometry.fat_count != 2
            || !geometry.mirroring_enabled
            || geometry.sectors_per_fat > 1024
            || entry.long_name.is_some()
            || entry.attributes & !0x20 != 0
            || !(1..=512).contains(&entry.file_size)
        {
            return Err(Unsupported);
        }
        let data_sector = |cluster: u32| {
            cluster
                .checked_sub(2)
                .filter(|&index| index < geometry.cluster_count)
                .and_then(|index| geometry.data_start_sector.checked_add(index))
                .ok_or(Allocation)
        };
        let file_sector = data_sector(entry.first_cluster)?;
        let root_sector = data_sector(geometry.root_cluster)?;
        if file_sector == root_sector {
            return Err(Allocation);
        }
        let device = target.device;
        if device.media_generation != expected_media_generation.get()
            || self.backend.registered_medium()? != *device
        {
            return Err(Medium);
        }
        let mut first = [0; FAT32_BOOT_SECTOR_BYTES];
        let mut second = [0; FAT32_BOOT_SECTOR_BYTES];
        let mut read = |sector: u32, output: &mut [u8; FAT32_BOOT_SECTOR_BYTES]| {
            self.backend
                .read_volume_bytes(record.volume, u64::from(sector) * 512, output)
                .map_err(Read)
        };
        read(0, &mut first)?;
        if parse_fat32_boot_sector(&first) != Ok(geometry) {
            return Err(Changed);
        }
        read(root_sector, &mut first)?;
        let directory =
            parse_fat32_short_directory::<1>(geometry, &first).map_err(|_| Allocation)?;
        if directory.entries() != [entry] {
            return Err(Changed);
        }
        // Both complete FATs must agree. Only the root and the file may have
        // allocated clusters. This rules out inbound links even from an
        // unreachable chain. The bound above limits this scan to 2048 reads.
        let reserved = u32::from(geometry.reserved_sectors);
        for sector in 0..geometry.sectors_per_fat {
            read(reserved + sector, &mut first)?;
            read(reserved + geometry.sectors_per_fat + sector, &mut second)?;
            if first != second {
                return Err(Allocation);
            }
            for (slot, raw) in first.chunks_exact(4).enumerate() {
                let cluster = sector * 128 + slot as u32;
                if cluster >= geometry.cluster_count + 2 {
                    break;
                }
                let value = u32::from_le_bytes(raw.try_into().unwrap()) & 0x0fff_ffff;
                let valid = match cluster {
                    0 => value >= 0x0fff_fff8,
                    1 => value == 0x0fff_ffff,
                    n if n == geometry.root_cluster || n == entry.first_cluster => {
                        value >= 0x0fff_fff8
                    }
                    _ => value == 0,
                };
                if !valid {
                    return Err(Allocation);
                }
            }
        }
        if self.backend.registered_medium()? != *device {
            return Err(Medium);
        }
        Ok((
            OpenFileExtent {
                registered_medium: device,
                volume: record.volume,
                mount_generation: record.mount_generation,
                object: record.object,
                file: request.file,
                partition_sector: file_sector,
                sector_bytes: target.bytes.start as usize..target.bytes.end as usize,
            },
            &mut self.backend.transport,
        ))
    }
}
