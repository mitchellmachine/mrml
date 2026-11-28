use core::sync::atomic::{Ordering, compiler_fence};

use crate::{DeviceAddress, GranuleHardwareOutcome, MemoryKind, MemoryMap, MemoryRegion, PAGE_SIZE, PhysAddr};

use super::{BootVtdObservations, DmaIsolation, PreparedColdVtdRoot, SINGLE_REQUESTER_VTD_TABLE_PAGES};

const ECAP_OFFSET: usize = 0x10;
const CAP_OFFSET: usize = 0x08;
const CCMD_OFFSET: usize = 0x28;
const FSTS_OFFSET: usize = 0x34;
const GCMD_OFFSET: usize = 0x18;
const GSTS_OFFSET: usize = 0x1c;
const RTADDR_OFFSET: usize = 0x20;
const GSTS_TRANSLATION_ENABLED: u32 = 1 << 31;
const GSTS_ROOT_POINTER_ACTIVE: u32 = 1 << 30;
const COMMAND_PENDING: u64 = 1 << 63;
const CCMD_GLOBAL_GRANULARITY: u64 = 1 << 61;
const IOTLB_GLOBAL_GRANULARITY: u64 = 1 << 60;
const CCMD_ACTUAL_SHIFT: u32 = 59;
const IOTLB_ACTUAL_SHIFT: u32 = 57;
const ACTUAL_MASK: u64 = 0b11;
const IOTLB_DRAIN_READS: u64 = 1 << 49;
const IOTLB_DRAIN_WRITES: u64 = 1 << 48;
const CAP_EXPLICIT_DRAIN: u64 = (1 << 55) | (1 << 54);
const IOTLB_OFFSET_DELTA: usize = 8;
const FIXED_ACCESS_END: usize = FSTS_OFFSET + size_of::<u32>();
const VTD_PERMISSION_MASK: u64 = 0b11;
const VTD_LARGE_PAGE: u64 = 1 << 7;
const VTD_ADDRESS_MASK: u64 = 0x000f_ffff_ffff_f000;
const FAULT_STATUS_MASK: u32 = 0xff;
const FAULT_VALID: u64 = 1 << 63;
const DMAR_HEADER_BYTES: usize = 48;
const DRHD_HEADER_BYTES: usize = 16;
const RMRR_HEADER_BYTES: usize = 24;
const DEVICE_SCOPE_HEADER_BYTES: usize = 6;
const MAX_PCI_PATH_DEPTH: usize = 8;
const MCFG_HEADER_BYTES: usize = 44;
const MCFG_ALLOCATION_BYTES: usize = 16;
const MAX_PHYSICAL_EXCLUSIVE: u64 = 1 << 52;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ColdVtdActivationError {
    Rejected(VtdError),
    /// The root may be reachable. Quiesce requesters and retain its backing.
    Uncertain(VtdError),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum VtdError {
    DrainUnsupported,
    ColdUnsupported,
    ColdNotReset,
    ColdStateChanged,
    ApertureInvalidationUnsupported,
    InvalidRegisterLayout,
    InsufficientRegisterAperture,
    InvalidLeaf,
    Busy,
    InvalidCompletion,
    InvalidFaultLayout,
    FaultPending,
    FaultChanged,
    UnitTableFull,
    WrongGranule,
    TranslationDisabled,
    RootPointerInactive,
    UnsupportedRootMode,
    InvalidRootAddress,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct VtdFaultSnapshot {
    pub status: u32,
    pub record_index: u8,
    pub requester_id: u16,
    pub reason: u8,
    pub read: bool,
    pub address: u64,
    record_high: u64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct VtdRegisterLayout {
    iotlb_offset: usize,
    fault_offset: usize,
    fault_records: u16,
    required_bytes: usize,
}

impl VtdRegisterLayout {
    pub fn from_capabilities(capability: u64, extended: u64) -> Result<Self, VtdError> {
        let invalidation_base = ((extended >> 8) & 0x3ff) as usize * 16;
        let iotlb_offset = invalidation_base
            .checked_add(IOTLB_OFFSET_DELTA)
            .ok_or(VtdError::InvalidRegisterLayout)?;
        if invalidation_base < FIXED_ACCESS_END {
            return Err(VtdError::InvalidRegisterLayout);
        }
        let fault_offset = (((capability >> 24) & 0x3ff) as usize)
            .checked_mul(16)
            .ok_or(VtdError::InvalidFaultLayout)?;
        let fault_records = (((capability >> 40) & 0xff) as u16) + 1;
        let fault_end = fault_offset
            .checked_add(usize::from(fault_records) * 16)
            .ok_or(VtdError::InvalidFaultLayout)?;
        if fault_offset < FIXED_ACCESS_END {
            return Err(VtdError::InvalidFaultLayout);
        }
        let invalidation_end = iotlb_offset + size_of::<u64>();
        if invalidation_base < fault_end && fault_offset < invalidation_end {
            return Err(VtdError::InvalidRegisterLayout);
        }
        Ok(Self {
            iotlb_offset,
            fault_offset,
            fault_records,
            required_bytes: core::cmp::max(invalidation_end, fault_end),
        })
    }

    /// Checks the proven register extent, not the rounded-up CPU mapping.
    pub fn require_aperture(self, register_bytes: usize) -> Result<(), VtdError> {
        if self.required_bytes > register_bytes {
            return Err(VtdError::InsufficientRegisterAperture);
        }
        Ok(())
    }

    pub const fn pages(self) -> u64 {
        (self.required_bytes as u64).div_ceil(PAGE_SIZE)
    }

    pub const fn bytes(self) -> u64 {
        self.pages() * PAGE_SIZE
    }
}

/// Only fixed, read-only observations from the remapper's first page.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum VtdBootRegister {
    Capability,
    ExtendedCapability,
    GlobalStatus,
    RootTableAddress,
}

impl VtdBootRegister {
    /// Exact register offset and read size in bytes, not an access grant.
    pub const fn location(self) -> (usize, usize) {
        match self {
            Self::Capability => (CAP_OFFSET, 8),
            Self::ExtendedCapability => (ECAP_OFFSET, 8),
            Self::GlobalStatus => (GSTS_OFFSET, 4),
            Self::RootTableAddress => (RTADDR_OFFSET, 8),
        }
    }
}

/// Copied register data from two matching samples. This is not a live
/// ownership or translation proof and never authorizes a physical read.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct VtdBootObservation {
    pub capability: u64,
    pub extended_capability: u64,
    pub global_status: u32,
    pub root_table_address: u64,
    pub advertised_layout: VtdRegisterLayout,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum VtdBootObservationError {
    Unavailable,
    Unstable,
    InvalidLayout(VtdError),
}

/// Sample exactly four fixed registers twice. The source must separately
/// establish access to the same unit for every read and preserve read width.
/// No dynamic offset is read and no table address is followed.
pub fn sample_boot_vtd_fixed(
    mut read: impl FnMut(VtdBootRegister) -> Option<u64>,
) -> Result<VtdBootObservation, VtdBootObservationError> {
    use VtdBootObservationError::{InvalidLayout, Unavailable, Unstable};
    use VtdBootRegister::*;

    let mut sample = || {
        let capability = read(Capability).filter(|&v| v != u64::MAX).ok_or(Unavailable)?;
        let extended = read(ExtendedCapability).filter(|&v| v != u64::MAX).ok_or(Unavailable)?;
        let status = read(GlobalStatus).filter(|&v| v < u64::from(u32::MAX)).ok_or(Unavailable)?;
        let root = read(RootTableAddress).filter(|&v| v != u64::MAX).ok_or(Unavailable)?;
        Ok((capability, extended, status as u32, root))
    };
    let (capability, extended_capability, global_status, root_table_address) = sample()?;
    if sample()? != (capability, extended_capability, global_status, root_table_address) {
        return Err(Unstable);
    }
    let advertised_layout = VtdRegisterLayout::from_capabilities(capability, extended_capability)
        .map_err(InvalidLayout)?;
    Ok(VtdBootObservation {
        capability,
        extended_capability,
        global_status,
        root_table_address,
        advertised_layout,
    })
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DmarError {
    Truncated,
    WrongSignature,
    InvalidLength,
    BadChecksum,
    InvalidHostAddressWidth,
    UnitTableFull,
    ScopeTableFull,
    InvalidRegisterBase,
    InvalidScope,
    UnsupportedRequesterScope,
    PathTooDeep,
    AmbiguousUnit,
    MissingUnit,
    ConfigReadFailed,
    MissingDevice,
    NotPciBridge,
    InvalidBusRange,
    NoRemappingUnit,
    IncompleteUnitCoverage,
    DuplicateUnitCoverage,
    InvalidReservedRegion,
    RequesterNeedsReservedMemory,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum McfgError {
    Truncated,
    WrongSignature,
    InvalidLength,
    BadChecksum,
    InvalidReserved,
    InvalidBusRange,
    InvalidAddress,
    AllocationTableFull,
    DuplicateOrOverlapping,
    MissingAllocation,
    SegmentTableFull,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct McfgAllocation {
    pub base: PhysAddr,
    pub segment: u16,
    pub start_bus: u8,
    pub end_bus: u8,
}

impl McfgAllocation {
    pub fn bytes(self) -> usize {
        (usize::from(self.end_bus) - usize::from(self.start_bus) + 1) << 20
    }

    pub fn physical_start(self) -> u64 {
        self.base.get() + (u64::from(self.start_bus) << 20)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct McfgTopology<const ALLOCATIONS: usize> {
    allocations: [Option<McfgAllocation>; ALLOCATIONS],
    count: usize,
}

impl<const ALLOCATIONS: usize> McfgTopology<ALLOCATIONS> {
    pub fn parse(table: &[u8]) -> Result<Self, McfgError> {
        if table.len() < MCFG_HEADER_BYTES {
            return Err(McfgError::Truncated);
        }
        if &table[..4] != b"MCFG" {
            return Err(McfgError::WrongSignature);
        }
        let length = read_mcfg_u32(table, 4)? as usize;
        if length != table.len()
            || !(length - MCFG_HEADER_BYTES).is_multiple_of(MCFG_ALLOCATION_BYTES)
        {
            return Err(McfgError::InvalidLength);
        }
        if table.iter().fold(0u8, |sum, byte| sum.wrapping_add(*byte)) != 0 {
            return Err(McfgError::BadChecksum);
        }
        if table[36..MCFG_HEADER_BYTES].iter().any(|byte| *byte != 0) {
            return Err(McfgError::InvalidReserved);
        }
        let mut topology = Self {
            allocations: [None; ALLOCATIONS],
            count: 0,
        };
        for bytes in table[MCFG_HEADER_BYTES..]
            .as_chunks::<MCFG_ALLOCATION_BYTES>()
            .0
        {
            if topology.count == ALLOCATIONS {
                return Err(McfgError::AllocationTableFull);
            }
            if bytes[12..].iter().any(|byte| *byte != 0) {
                return Err(McfgError::InvalidReserved);
            }
            if bytes[10] > bytes[11] {
                return Err(McfgError::InvalidBusRange);
            }
            let base_value = u64::from_le_bytes(bytes[..8].try_into().unwrap());
            let base = PhysAddr::new(base_value).map_err(|_| McfgError::InvalidAddress)?;
            let buses_from_zero = u64::from(bytes[11]) + 1;
            let bytes_len = buses_from_zero
                .checked_mul(1 << 20)
                .ok_or(McfgError::InvalidAddress)?;
            let end = base_value
                .checked_add(bytes_len)
                .ok_or(McfgError::InvalidAddress)?;
            if base_value == 0
                || !base_value.is_multiple_of(1 << 20)
                || end > MAX_PHYSICAL_EXCLUSIVE
            {
                return Err(McfgError::InvalidAddress);
            }
            let allocation = McfgAllocation {
                base,
                segment: u16::from_le_bytes([bytes[8], bytes[9]]),
                start_bus: bytes[10],
                end_bus: bytes[11],
            };
            if topology.allocations().any(|existing| {
                ranges_overlap(
                    existing.physical_start(),
                    existing.bytes() as u64,
                    allocation.physical_start(),
                    allocation.bytes() as u64,
                ) || (existing.segment == allocation.segment
                    && bus_ranges_overlap(existing, &allocation))
            }) {
                return Err(McfgError::DuplicateOrOverlapping);
            }
            topology.allocations[topology.count] = Some(allocation);
            topology.count += 1;
        }
        if topology.count == 0 {
            return Err(McfgError::MissingAllocation);
        }
        Ok(topology)
    }

    pub fn allocations(&self) -> impl Iterator<Item = &McfgAllocation> {
        self.allocations[..self.count].iter().flatten()
    }

    fn covers(&self, address: DeviceAddress) -> bool {
        self.allocations().any(|allocation| {
            allocation.segment == address.segment()
                && (allocation.start_bus..=allocation.end_bus).contains(&address.bus())
        })
    }
}

fn bus_ranges_overlap(left: &McfgAllocation, right: &McfgAllocation) -> bool {
    left.start_bus <= right.end_bus && right.start_bus <= left.end_bus
}

fn ranges_overlap(left: u64, left_len: u64, right: u64, right_len: u64) -> bool {
    left < right + right_len && right < left + left_len
}

fn read_mcfg_u32(bytes: &[u8], offset: usize) -> Result<u32, McfgError> {
    let source = bytes.get(offset..offset + 4).ok_or(McfgError::Truncated)?;
    Ok(u32::from_le_bytes(source.try_into().unwrap()))
}

pub trait PciConfigSpace {
    fn read_u32(&mut self, address: DeviceAddress, offset: u16) -> Option<u32>;
}

struct McfgBoundedReader<'a, C, const ALLOCATIONS: usize> {
    mcfg: &'a McfgTopology<ALLOCATIONS>,
    config: &'a mut C,
}

impl<C: PciConfigSpace, const ALLOCATIONS: usize> PciConfigSpace
    for McfgBoundedReader<'_, C, ALLOCATIONS>
{
    fn read_u32(&mut self, address: DeviceAddress, offset: u16) -> Option<u32> {
        if !self.mcfg.covers(address) {
            return None;
        }
        self.config.read_u32(address, offset)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum EcamCommandError {
    OutsideWindow,
    Absent,
    CommandChanged,
    ReadbackMismatch,
}

/// One uniquely mapped PCIe ECAM segment window.
pub struct NativeEcamSegment {
    base: *const u8,
    bytes: usize,
    segment: u16,
    start_bus: u8,
    end_bus: u8,
}

impl NativeEcamSegment {
    /// # Safety
    ///
    /// `base..base + bytes` must remain a mapped, uncached ECAM window for the
    /// stated segment and inclusive bus range. Configuration access must be
    /// serialized against removal and firmware ownership changes.
    pub unsafe fn new(
        base: *const u8,
        bytes: usize,
        segment: u16,
        start_bus: u8,
        end_bus: u8,
    ) -> Result<Self, DmarError> {
        let buses = usize::from(end_bus)
            .checked_sub(usize::from(start_bus))
            .and_then(|span| span.checked_add(1))
            .ok_or(DmarError::InvalidBusRange)?;
        let required = buses
            .checked_mul(1 << 20)
            .ok_or(DmarError::InvalidBusRange)?;
        if base.is_null() || !(base as usize).is_multiple_of(4096) || bytes < required {
            return Err(DmarError::InvalidBusRange);
        }
        Ok(Self {
            base,
            bytes,
            segment,
            start_bus,
            end_bus,
        })
    }

    /// # Safety
    ///
    /// `base` must map `allocation.physical_start()` for `allocation.bytes()`
    /// bytes with the same lifetime and serialization guarantees as `new`.
    pub unsafe fn from_allocation(
        base: *const u8,
        bytes: usize,
        allocation: McfgAllocation,
    ) -> Result<Self, DmarError> {
        // SAFETY: forwarded unchanged from this function's contract.
        unsafe {
            Self::new(
                base,
                bytes,
                allocation.segment,
                allocation.start_bus,
                allocation.end_bus,
            )
        }
    }

    /// Changes only PCI Command.BusMasterEnable and checks the readback.
    /// A readback error is uncertain: retain the assignment and its backing.
    ///
    /// # Safety
    ///
    /// The caller must hold the exact function's exclusive PCI assignment,
    /// guarantee that its ECAM page is writable device memory, and prevent
    /// replacement, unmapping, or concurrent configuration writers for the
    /// whole sequence. Before enabling, the caller must independently verify
    /// the live identity and have installed and synchronized DMA isolation.
    pub unsafe fn set_bus_master(
        &mut self,
        address: DeviceAddress,
        before: u16,
        enabled: bool,
    ) -> Result<(), EcamCommandError> {
        let location = self
            .dword_location(address, 4)
            .ok_or(EcamCommandError::OutsideWindow)?;
        let identity = self
            .read_u32(address, 0)
            .ok_or(EcamCommandError::OutsideWindow)?;
        if matches!(identity as u16, 0 | u16::MAX) {
            return Err(EcamCommandError::Absent);
        }
        let live = self
            .read_u32(address, 4)
            .ok_or(EcamCommandError::OutsideWindow)?;
        if live as u16 != before {
            return Err(EcamCommandError::CommandChanged);
        }
        let next = (before & !4) | if enabled { 4 } else { 0 };
        if next == before {
            return Ok(());
        }
        // SAFETY: the dword location bounds and aligns this narrower write.
        // The caller retains the writable, mapped ECAM page and exclusive
        // configuration authority; the adjacent Status word is not written.
        unsafe {
            self.base
                .cast_mut()
                .add(location)
                .cast::<u16>()
                .write_volatile(next)
        };
        let after = self
            .read_u32(address, 4)
            .ok_or(EcamCommandError::ReadbackMismatch)?;
        if after as u16 != next {
            return Err(EcamCommandError::ReadbackMismatch);
        }
        Ok(())
    }

    fn dword_location(&self, address: DeviceAddress, offset: u16) -> Option<usize> {
        if !self.covers(address) || offset > 4092 || !offset.is_multiple_of(4) {
            return None;
        }
        let relative_bus = usize::from(address.bus() - self.start_bus);
        let location = (relative_bus << 20)
            | (usize::from(address.device()) << 15)
            | (usize::from(address.function()) << 12)
            | usize::from(offset);
        (location <= self.bytes.checked_sub(4)?).then_some(location)
    }

    fn covers(&self, address: DeviceAddress) -> bool {
        address.segment() == self.segment
            && address.bus() >= self.start_bus
            && address.bus() <= self.end_bus
    }
}

impl PciConfigSpace for NativeEcamSegment {
    fn read_u32(&mut self, address: DeviceAddress, offset: u16) -> Option<u32> {
        let location = self.dword_location(address, offset)?;
        // SAFETY: construction establishes the mapped ECAM window and the
        // checked location is naturally aligned within a 4 KiB function.
        Some(unsafe { self.base.add(location).cast::<u32>().read_volatile() })
    }
}

pub struct EcamSegments<const SEGMENTS: usize> {
    windows: [Option<NativeEcamSegment>; SEGMENTS],
    count: usize,
}

impl<const SEGMENTS: usize> EcamSegments<SEGMENTS> {
    pub fn new() -> Self {
        Self {
            windows: core::array::from_fn(|_| None),
            count: 0,
        }
    }

    pub fn push(&mut self, window: NativeEcamSegment) -> Result<(), McfgError> {
        if self.count == SEGMENTS {
            return Err(McfgError::SegmentTableFull);
        }
        if self.windows[..self.count].iter().flatten().any(|existing| {
            existing.segment == window.segment
                && existing.start_bus <= window.end_bus
                && window.start_bus <= existing.end_bus
        }) {
            return Err(McfgError::DuplicateOrOverlapping);
        }
        self.windows[self.count] = Some(window);
        self.count += 1;
        Ok(())
    }
}

impl<const SEGMENTS: usize> Default for EcamSegments<SEGMENTS> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const SEGMENTS: usize> PciConfigSpace for EcamSegments<SEGMENTS> {
    fn read_u32(&mut self, address: DeviceAddress, offset: u16) -> Option<u32> {
        self.windows[..self.count]
            .iter_mut()
            .flatten()
            .find(|window| window.covers(address))?
            .read_u32(address, offset)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PciPathElement {
    pub device: u8,
    pub function: u8,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DmarDeviceScope {
    pub scope_type: u8,
    pub enumeration_id: u8,
    pub start_bus: u8,
    pub path: [PciPathElement; MAX_PCI_PATH_DEPTH],
    pub path_len: u8,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DmarUnit {
    pub segment: u16,
    pub register_base: PhysAddr,
    pub include_all: bool,
    scope_start: u16,
    scope_len: u16,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DmarReservedRegion {
    pub segment: u16,
    pub base: PhysAddr,
    pub end_exclusive: u64,
    scope_start: usize,
    scope_end: usize,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct VtdRequesterRoute {
    requester: DeviceAddress,
    register_base: PhysAddr,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CompleteVtdRoutes<const UNITS: usize> {
    routes: [VtdRequesterRoute; UNITS],
}

impl<const UNITS: usize> CompleteVtdRoutes<UNITS> {
    pub const fn routes(&self) -> &[VtdRequesterRoute; UNITS] {
        &self.routes
    }

    pub const fn into_routes(self) -> [VtdRequesterRoute; UNITS] {
        self.routes
    }

    #[cfg(test)]
    pub(crate) const fn for_test(routes: [VtdRequesterRoute; UNITS]) -> Self {
        Self { routes }
    }
}

impl VtdRequesterRoute {
    pub const fn requester(self) -> DeviceAddress {
        self.requester
    }

    pub const fn register_base(self) -> PhysAddr {
        self.register_base
    }

    #[cfg(test)]
    pub(crate) const fn for_test(requester: DeviceAddress, register_base: PhysAddr) -> Self {
        Self {
            requester,
            register_base,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DmarTopology<const UNITS: usize, const SCOPES: usize> {
    pub host_address_width: u8,
    pub flags: u8,
    units: [Option<DmarUnit>; UNITS],
    scopes: [Option<DmarDeviceScope>; SCOPES],
    reserved: [Option<DmarReservedRegion>; SCOPES],
    unit_count: usize,
    scope_count: usize,
    reserved_count: usize,
    unhandled_structures: bool,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum BootVtdInventoryError {
    InvalidArena,
    UnsupportedTopology,
    SegmentMismatch,
    UncoveredSegment,
    ArenaOverlap,
    ApertureOverlap,
    RegisterExtentUnavailable,
    RegisterExtentNotMmio,
    InvalidRegisterExtent,
    InvalidRequesterInventory,
    PolicyPinMismatch,
    ConfigUnavailable,
    RequesterMismatch,
    BusMasterEnabled(DeviceAddress),
    PciePendingStatusUnverified(DeviceAddress),
    PcieTransactionsPending(DeviceAddress),
    RouteNotVerified(DmarError),
}

/// One expected PCI function and remapper binding from a platform inventory
/// independent of the DMAR scopes and the config reads being checked.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct BootPciRequester {
    pub address: DeviceAddress,
    pub vendor_device: u32,
    pub remapper: PhysAddr,
}

/// Read-only result for one endpoint after a complete pinned census. This
/// observation carries no authority and does not establish posted-write drain.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct BootPciePendingObservation {
    requester: BootPciRequester,
    requester_count: usize,
    capability_offset: u16,
}

impl BootPciePendingObservation {
    pub const fn requester(&self) -> BootPciRequester {
        self.requester
    }

    pub const fn requester_count(&self) -> usize {
        self.requester_count
    }

    pub const fn capability_offset(&self) -> u16 {
        self.capability_offset
    }
}

fn check_selected_pcie_device_status<C: PciConfigSpace>(
    requester: BootPciRequester,
    config: &mut C,
) -> Result<u16, BootVtdInventoryError> {
    use BootVtdInventoryError::*;
    let address = requester.address;
    let unverified = PciePendingStatusUnverified(address);
    let mut read = |offset| config.read_u32(address, offset)
        .filter(|&value| value != u32::MAX)
        .ok_or(ConfigUnavailable);
    let mut sample = || {
        if read(0)? != requester.vendor_device {
            return Err(RequesterMismatch);
        }
        let command_status = read(4)?;
        if command_status & (1 << 2) != 0 {
            return Err(BusMasterEnabled(address));
        }
        // This preflight applies to conventional endpoint headers, not
        // bridges, root ports, or CardBus with a different pointer layout.
        if command_status & (1 << 20) == 0 || (read(0x0c)? >> 16) & 0x7f != 0 {
            return Err(unverified);
        }
        let mut offset = (read(0x34)? & 0xff) as u16;
        let mut visited = 0u64;
        let mut pcie = None;
        while offset != 0 {
            if !(0x40..=0xfc).contains(&offset) || offset & 3 != 0 {
                return Err(unverified);
            }
            let bit = 1u64 << (offset / 4);
            if visited & bit != 0 {
                return Err(unverified);
            }
            visited |= bit;
            let header = read(offset)?;
            if header & 0xff == 0x10 {
                let version = (header >> 16) & 0x0f;
                let port_type = (header >> 20) & 0x0f;
                if offset > 0xf4 || !matches!(version, 1 | 2) || port_type > 1
                    || pcie.replace((offset, header)).is_some()
                {
                    return Err(unverified);
                }
            }
            offset = ((header >> 8) & 0xff) as u16;
        }
        let (capability, header) = pcie.ok_or(unverified)?;
        if visited & (0b110u64 << (capability / 4)) != 0 {
            return Err(unverified);
        }
        // Device Control is the low word at cap+8; Device Status is high.
        if read(capability + 8)? & (1 << 21) != 0 {
            return Err(PcieTransactionsPending(address));
        }
        if read(4)? & (1 << 2) != 0 {
            return Err(BusMasterEnabled(address));
        }
        if read(0)? != requester.vendor_device {
            return Err(RequesterMismatch);
        }
        Ok((capability, header))
    };
    let first = sample()?;
    if first != sample()? {
        return Err(unverified);
    }
    Ok(first.0)
}

const BOOT_PCI_POLICY_TAG: &[u8] = b"MRML-BOOT-PCI-POLICY-v1\0";
const BOOT_PCI_WINDOW_BYTES: usize = 12;
const BOOT_PCI_REQUESTER_BYTES: usize = 16;
const MAX_BOOT_PCI_ENTRIES: usize = 256;
pub const MAX_BOOT_PCI_POLICY_REQUESTERS: usize = MAX_BOOT_PCI_ENTRIES;
pub const MAX_BOOT_PCI_POLICY_BYTES: usize = BOOT_PCI_POLICY_TAG.len() + 4
    + MAX_BOOT_PCI_ENTRIES * (BOOT_PCI_WINDOW_BYTES + BOOT_PCI_REQUESTER_BYTES);

fn boot_pci_window_record(window: &McfgAllocation) -> [u8; BOOT_PCI_WINDOW_BYTES] {
    let mut record = [0; BOOT_PCI_WINDOW_BYTES];
    record[..2].copy_from_slice(&window.segment.to_le_bytes());
    record[2..4].copy_from_slice(&[window.start_bus, window.end_bus]);
    record[4..].copy_from_slice(&window.base.get().to_le_bytes());
    record
}

impl BootPciRequester {
    fn key(self) -> (u16, u8, u8) {
        (
            self.address.segment(),
            self.address.bus(),
            self.address.device() << 3 | self.address.function(),
        )
    }

    fn encode_record(self) -> [u8; BOOT_PCI_REQUESTER_BYTES] {
        let (segment, bus, rid) = self.key();
        let mut record = [0; BOOT_PCI_REQUESTER_BYTES];
        record[..2].copy_from_slice(&segment.to_le_bytes());
        record[2..4].copy_from_slice(&[bus, rid]);
        record[4..8].copy_from_slice(&self.vendor_device.to_le_bytes());
        record[8..].copy_from_slice(&self.remapper.get().to_le_bytes());
        record
    }

    fn decode_record(record: &[u8; BOOT_PCI_REQUESTER_BYTES]) -> Result<Self, BootVtdInventoryError> {
        use BootVtdInventoryError::InvalidRequesterInventory as Invalid;
        Ok(Self {
            address: DeviceAddress::new(
                u16::from_le_bytes([record[0], record[1]]), record[2], record[3] >> 3, record[3] & 7,
            ).map_err(|_| Invalid)?,
            vendor_device: u32::from_le_bytes(record[4..8].try_into().unwrap()),
            remapper: PhysAddr::new(u64::from_le_bytes(record[8..].try_into().unwrap()))
                .map_err(|_| Invalid)?,
        })
    }
}

/// Exact ECAM geometry and expected PCI routes matched against a pin from
/// independently authenticated owner policy. This does not attest the live
/// platform and cannot grant register access, DMA authority, or exclusivity.
#[derive(Debug)]
pub struct PinnedBootPciPolicy<'a, const ALLOCATIONS: usize> {
    mcfg: &'a McfgTopology<ALLOCATIONS>,
    expected: &'a [BootPciRequester],
}

impl<'a, const ALLOCATIONS: usize> PinnedBootPciPolicy<'a, ALLOCATIONS> {
    pub(super) fn windows(&self) -> impl Iterator<Item = &McfgAllocation> {
        self.mcfg.allocations()
    }

    /// Canonical SHA3-512 pin. Window order is (segment, first bus); devices
    /// are ordered by (segment, bus, device, function). Hash fields are
    /// fixed-width and little-endian, never Rust struct memory.
    pub fn digest(
        mcfg: &McfgTopology<ALLOCATIONS>,
        expected: &[BootPciRequester],
    ) -> Result<[u8; 64], BootVtdInventoryError> {
        Self::validate_encoding(mcfg, expected)?;
        let mut hash = mrml_crypto::Sha3_512::new();
        Self::emit(mcfg, expected, |bytes| hash.update(bytes));
        Ok(hash.finalize())
    }

    fn validate_encoding(
        mcfg: &McfgTopology<ALLOCATIONS>,
        expected: &[BootPciRequester],
    ) -> Result<(), BootVtdInventoryError> {
        use BootVtdInventoryError::InvalidRequesterInventory;
        validate_boot_pci_requesters(mcfg, expected)?;
        let mut previous = None;
        for window in mcfg.allocations() {
            let key = (window.segment, window.start_bus);
            if previous.is_some_and(|item| item >= key) {
                return Err(InvalidRequesterInventory);
            }
            previous = Some(key);
        }
        let mut previous = None;
        for record in expected {
            let key = record.key();
            if previous.is_some_and(|item| item >= key) || record.remapper.get() == 0 {
                return Err(InvalidRequesterInventory);
            }
            previous = Some(key);
        }
        Ok(())
    }

    fn emit(
        mcfg: &McfgTopology<ALLOCATIONS>,
        expected: &[BootPciRequester],
        mut write: impl FnMut(&[u8]),
    ) {
        write(BOOT_PCI_POLICY_TAG);
        write(&(mcfg.count as u16).to_le_bytes());
        for window in mcfg.allocations() {
            write(&boot_pci_window_record(window));
        }
        write(&(expected.len() as u16).to_le_bytes());
        for requester in expected {
            write(&requester.encode_record());
        }
    }

    /// Encode the exact bytes whose digest is matched to the owner pin.
    /// Validation and length checks precede all writes.
    pub fn encode(
        mcfg: &McfgTopology<ALLOCATIONS>,
        expected: &[BootPciRequester],
        output: &mut [u8],
    ) -> Result<usize, BootVtdInventoryError> {
        Self::validate_encoding(mcfg, expected)?;
        let length = BOOT_PCI_POLICY_TAG.len() + 4
            + mcfg.count * BOOT_PCI_WINDOW_BYTES + expected.len() * BOOT_PCI_REQUESTER_BYTES;
        if length > output.len() {
            return Err(BootVtdInventoryError::InvalidRequesterInventory);
        }
        let mut cursor = 0;
        Self::emit(mcfg, expected, |bytes| {
            output[cursor..cursor + bytes.len()].copy_from_slice(bytes);
            cursor += bytes.len();
        });
        Ok(length)
    }

    /// Reconcile the encoded owner policy with the firmware's exact window
    /// geometry. No record is emitted into scratch on any validation failure.
    /// The pin comes from independently authenticated owner policy.
    pub fn decode_pinned(
        owner_pin: [u8; 64],
        mcfg: &'a McfgTopology<ALLOCATIONS>,
        wire: &[u8],
        scratch: &'a mut [BootPciRequester],
    ) -> Result<Self, BootVtdInventoryError> {
        use BootVtdInventoryError::InvalidRequesterInventory as Invalid;
        validate_boot_pci_windows(mcfg)?;
        let fields = wire.strip_prefix(BOOT_PCI_POLICY_TAG).ok_or(Invalid)?;
        let (count, fields) = fields.split_first_chunk::<2>().ok_or(Invalid)?;
        if usize::from(u16::from_le_bytes(*count)) != mcfg.count {
            return Err(Invalid);
        }
        let (windows, fields) = fields.split_at_checked(mcfg.count * BOOT_PCI_WINDOW_BYTES)
            .ok_or(Invalid)?;
        let mut previous = None;
        for (window, record) in mcfg.allocations().zip(windows.as_chunks::<BOOT_PCI_WINDOW_BYTES>().0) {
            let key = (window.segment, window.start_bus);
            if previous.is_some_and(|item| item >= key) || boot_pci_window_record(window) != *record {
                return Err(Invalid);
            }
            previous = Some(key);
        }
        let (count, fields) = fields.split_first_chunk::<2>().ok_or(Invalid)?;
        let count = usize::from(u16::from_le_bytes(*count));
        if count == 0 || count > MAX_BOOT_PCI_ENTRIES || count > scratch.len()
            || fields.len() != count * BOOT_PCI_REQUESTER_BYTES
        {
            return Err(Invalid);
        }
        if owner_pin == [0; 64] || mrml_crypto::Sha3_512::digest(wire) != owner_pin {
            return Err(BootVtdInventoryError::PolicyPinMismatch);
        }
        let records = fields.as_chunks::<BOOT_PCI_REQUESTER_BYTES>().0;
        let mut previous = None;
        for record in records {
            let requester = BootPciRequester::decode_record(record)?;
            let key = requester.key();
            if previous.is_some_and(|item| item >= key)
                || !mcfg.covers(requester.address)
                || matches!(requester.vendor_device as u16, 0 | u16::MAX)
                || requester.remapper.get() == 0
            {
                return Err(Invalid);
            }
            previous = Some(key);
        }
        for (slot, record) in scratch.iter_mut().zip(records) {
            *slot = BootPciRequester::decode_record(record)?;
        }
        Ok(Self { mcfg, expected: &scratch[..count] })
    }

    /// The pin must come from authenticated owner policy, not from the supplied
    /// inventory, firmware topology, or a live configuration scan.
    pub fn bind(
        owner_pin: [u8; 64],
        mcfg: &'a McfgTopology<ALLOCATIONS>,
        expected: &'a [BootPciRequester],
    ) -> Result<Self, BootVtdInventoryError> {
        if owner_pin == [0; 64] || Self::digest(mcfg, expected)? != owner_pin {
            return Err(BootVtdInventoryError::PolicyPinMismatch);
        }
        Ok(Self { mcfg, expected })
    }
}

fn validate_boot_pci_windows<const ALLOCATIONS: usize>(
    mcfg: &McfgTopology<ALLOCATIONS>,
) -> Result<(), BootVtdInventoryError> {
    let mut buses = 0usize;
    for allocation in mcfg.allocations() {
        buses = buses.checked_add(usize::from(allocation.end_bus - allocation.start_bus) + 1)
            .filter(|&count| count <= MAX_BOOT_PCI_ENTRIES)
            .ok_or(BootVtdInventoryError::InvalidRequesterInventory)?;
    }
    Ok(())
}

fn validate_boot_pci_requesters<const ALLOCATIONS: usize>(
    mcfg: &McfgTopology<ALLOCATIONS>,
    expected: &[BootPciRequester],
) -> Result<(), BootVtdInventoryError> {
    use BootVtdInventoryError::InvalidRequesterInventory;
    validate_boot_pci_windows(mcfg)?;
    if expected.is_empty() || expected.len() > MAX_BOOT_PCI_ENTRIES {
        return Err(InvalidRequesterInventory);
    }
    for (i, function) in expected.iter().enumerate() {
        if matches!(function.vendor_device as u16, 0 | u16::MAX)
            || expected[..i].iter().any(|prior| prior.address == function.address)
            || !mcfg.covers(function.address)
        {
            return Err(InvalidRequesterInventory);
        }
    }
    Ok(())
}

/// Firmware-described remappers that a later deny-all transition would
/// have to cover. This is not live ownership, DMA exclusion, or authority.
#[derive(Debug)]
pub struct BootVtdInventory<'a> {
    arena: MemoryRegion,
    units: &'a [Option<DmarUnit>],
}

impl BootVtdInventory<'_> {
    pub const fn arena(&self) -> MemoryRegion {
        self.arena
    }

    pub fn units(&self) -> impl Iterator<Item = &DmarUnit> {
        self.units.iter().flatten()
    }
}

impl<const UNITS: usize, const SCOPES: usize> DmarTopology<UNITS, SCOPES> {
    pub fn parse(table: &[u8]) -> Result<Self, DmarError> {
        if table.len() < DMAR_HEADER_BYTES {
            return Err(DmarError::Truncated);
        }
        if &table[..4] != b"DMAR" {
            return Err(DmarError::WrongSignature);
        }
        let length = read_u32(table, 4)? as usize;
        if length != table.len() || length < DMAR_HEADER_BYTES {
            return Err(DmarError::InvalidLength);
        }
        if table.iter().fold(0u8, |sum, byte| sum.wrapping_add(*byte)) != 0 {
            return Err(DmarError::BadChecksum);
        }
        let host_address_width = table[36]
            .checked_add(1)
            .ok_or(DmarError::InvalidHostAddressWidth)?;
        if !(32..=52).contains(&host_address_width) {
            return Err(DmarError::InvalidHostAddressWidth);
        }
        let mut topology = Self {
            host_address_width,
            flags: table[37],
            units: [None; UNITS],
            scopes: [None; SCOPES],
            reserved: [None; SCOPES],
            unit_count: 0,
            scope_count: 0,
            reserved_count: 0,
            unhandled_structures: false,
        };
        let mut offset = DMAR_HEADER_BYTES;
        while offset < length {
            let header_end = offset.checked_add(4).ok_or(DmarError::InvalidLength)?;
            if header_end > length {
                return Err(DmarError::Truncated);
            }
            let structure_type = read_u16(table, offset)?;
            let structure_len = read_u16(table, offset + 2)? as usize;
            if structure_len < 4 {
                return Err(DmarError::InvalidLength);
            }
            let end = offset
                .checked_add(structure_len)
                .ok_or(DmarError::InvalidLength)?;
            if end > length {
                return Err(DmarError::Truncated);
            }
            match structure_type {
                0 => topology.parse_drhd(&table[offset..end])?,
                1 => topology.parse_rmrr(&table[offset..end])?,
                _ => topology.unhandled_structures = true,
            }
            offset = end;
        }
        if topology.unit_count == 0 {
            return Err(DmarError::MissingUnit);
        }
        Ok(topology)
    }

    pub fn units(&self) -> impl Iterator<Item = &DmarUnit> {
        self.units[..self.unit_count].iter().flatten()
    }

    pub fn reserved_regions(&self) -> impl Iterator<Item = &DmarReservedRegion> {
        self.reserved[..self.reserved_count].iter().flatten()
    }

    /// Cross-checks the DMAR inventory against the described PCI segments and
    /// the exact host-table arena. Even a successful inventory does not prove
    /// platform completeness or describe the live requester or translation
    /// state. In particular ECAM availability is not DMA ownership.
    pub fn boot_vtd_inventory<const ALLOCATIONS: usize>(
        &self,
        mcfg: &McfgTopology<ALLOCATIONS>,
        arena: MemoryRegion,
    ) -> Result<BootVtdInventory<'_>, BootVtdInventoryError> {
        let inventory = self.check_boot_vtd_metadata(mcfg, arena)?;
        if mcfg.allocations().any(|allocation| {
            !self.units().any(|unit| unit.include_all && unit.segment == allocation.segment)
        }) {
            return Err(BootVtdInventoryError::UncoveredSegment);
        }
        Ok(inventory)
    }

    /// Validate full register ranges from the exact observed inventory.
    /// Reject a different number of units or any missing segment/base key.
    /// Neither the read plan nor the result grants live access or ownership.
    pub fn check_observed_boot_vtd_register_ranges<const ALLOCATIONS: usize, const OBSERVED: usize>(
        &self,
        mcfg: &McfgTopology<ALLOCATIONS>,
        arena: MemoryRegion,
        memory: &MemoryMap<'_>,
        observations: &BootVtdObservations<OBSERVED>,
    ) -> Result<[Option<MemoryRegion>; UNITS], BootVtdInventoryError> {
        if observations.units().count() != self.unit_count {
            return Err(BootVtdInventoryError::RegisterExtentUnavailable);
        }
        self.check_boot_vtd_register_ranges(mcfg, arena, memory, |segment, base| {
            observations.for_unit(segment, base).map(|value| value.advertised_layout)
        })
    }

    /// Validate the entire advertised register footprint of each boot unit
    /// before it can be considered for mapping. Layouts must come from an
    /// independently scoped source keyed by the exact segment and base.
    /// This check does not map, read, or authorize device registers.
    pub fn check_boot_vtd_register_ranges<const ALLOCATIONS: usize>(
        &self,
        mcfg: &McfgTopology<ALLOCATIONS>,
        arena: MemoryRegion,
        memory: &MemoryMap<'_>,
        mut layout: impl FnMut(u16, PhysAddr) -> Option<VtdRegisterLayout>,
    ) -> Result<[Option<MemoryRegion>; UNITS], BootVtdInventoryError> {
        use BootVtdInventoryError::*;

        let inventory = self.boot_vtd_inventory(mcfg, arena)?;
        let mut checked: [Option<MemoryRegion>; UNITS] = [None; UNITS];
        for (index, unit) in inventory.units().enumerate() {
            let pages = layout(unit.segment, unit.register_base)
                .ok_or(RegisterExtentUnavailable)?
                .pages();
            let range = MemoryRegion::new(unit.register_base, pages, MemoryKind::Mmio)
                .map_err(|_| InvalidRegisterExtent)?;
            if range.end() > 1u64 << self.host_address_width {
                return Err(InvalidRegisterExtent);
            }
            let intersects = |start, end| range.start().get() < end && start < range.end();
            if intersects(arena.start().get(), arena.end()) {
                return Err(ArenaOverlap);
            }
            if self.units().any(|peer| {
                let base = peer.register_base.get();
                peer.register_base != unit.register_base && intersects(base, base + PAGE_SIZE)
            }) || checked[..index].iter().flatten().any(|prior| {
                intersects(prior.start().get(), prior.end())
            }) || self.reserved_regions().any(|reserved| {
                intersects(reserved.base.get(), reserved.end_exclusive)
            }) || mcfg.allocations().any(|allocation| {
                let base = allocation.physical_start();
                intersects(base, base + allocation.bytes() as u64)
            }) {
                return Err(ApertureOverlap);
            }
            if !memory.regions().iter().any(|region| {
                region.kind() == MemoryKind::Mmio
                    && region.start() <= range.start()
                    && range.end() <= region.end()
            }) {
                return Err(RegisterExtentNotMmio);
            }
            checked[index] = Some(range);
        }
        Ok(checked)
    }

    fn check_boot_vtd_metadata<const ALLOCATIONS: usize>(
        &self,
        mcfg: &McfgTopology<ALLOCATIONS>,
        arena: MemoryRegion,
    ) -> Result<BootVtdInventory<'_>, BootVtdInventoryError> {
        use BootVtdInventoryError::*;
        let limit = 1u64 << self.host_address_width;
        let start = arena.start().get();
        let end = arena.end();
        if arena.kind() != MemoryKind::BootHostTables
            || start < 0x10_0000
            || arena.pages() > 256
            || end > limit.min(1 << 47)
        {
            return Err(InvalidArena);
        }
        if self.unhandled_structures
            || self.units().any(|unit| {
                unit.register_base.get() >= limit
                    || self.scopes(unit).any(|scope| !matches!(scope.scope_type, 1..=4))
            })
        {
            return Err(UnsupportedTopology);
        }
        let described = |segment| mcfg.allocations().any(|allocation| allocation.segment == segment);
        if self.units().any(|unit| !described(unit.segment))
            || self.reserved_regions().any(|region| !described(region.segment))
        {
            return Err(SegmentMismatch);
        }
        let overlaps = |base, top| start < top && base < end;
        if self.reserved_regions().any(|region| overlaps(region.base.get(), region.end_exclusive))
            || self.units().any(|unit| {
                let base = unit.register_base.get();
                overlaps(base, base + PAGE_SIZE)
            })
            || mcfg.allocations().any(|allocation| {
                let base = allocation.physical_start();
                overlaps(base, base + allocation.bytes() as u64)
            })
        {
            return Err(ArenaOverlap);
        }
        // Different platform apertures must never describe the same
        // physical bytes, even across PCI segments.
        for allocation in mcfg.allocations() {
            let base = allocation.physical_start();
            let bytes = allocation.bytes() as u64;
            if self.units().any(|unit| {
                ranges_overlap(base, bytes, unit.register_base.get(), PAGE_SIZE)
            }) || self.reserved_regions().any(|region| {
                let start = region.base.get();
                ranges_overlap(base, bytes, start, region.end_exclusive - start)
            }) {
                return Err(ApertureOverlap);
            }
        }
        if self.reserved_regions().any(|region| {
            let base = region.base.get();
            let bytes = region.end_exclusive - base;
            self.units().any(|unit| {
                ranges_overlap(base, bytes, unit.register_base.get(), PAGE_SIZE)
            })
        }) {
            return Err(ApertureOverlap);
        }
        Ok(BootVtdInventory {
            arena,
            units: &self.units[..self.unit_count],
        })
    }

    /// Compare all conventional requester IDs in bounded admitted ECAM
    /// windows with an independent expected inventory. This can check
    /// explicit-only DMAR routing; it cannot prove the input windows were
    /// exhaustive, hardware requester aliases, non-PCI traffic, or that
    /// translation is enabled. No register or configuration writes occur.
    /// The caller must hold topology stable across the observation.
    fn check_boot_pci_requesters<C: PciConfigSpace, const ALLOCATIONS: usize>(
        &self,
        mcfg: &McfgTopology<ALLOCATIONS>,
        arena: MemoryRegion,
        expected: &[BootPciRequester],
        config: &mut C,
        require_bus_master_off: bool,
    ) -> Result<(), BootVtdInventoryError> {
        use BootVtdInventoryError::*;
        let check_command = |space: &mut C, address| {
            if require_bus_master_off {
                let command = space.read_u32(address, 4)
                    .filter(|value| *value != u32::MAX)
                    .ok_or(ConfigUnavailable)?;
                if command & (1 << 2) != 0 {
                    return Err(BusMasterEnabled(address));
                }
            }
            Ok(())
        };
        self.check_boot_vtd_metadata(mcfg, arena)?;
        validate_boot_pci_requesters(mcfg, expected)?;
        let mut route_reads = McfgBoundedReader { mcfg, config };
        let mut seen = 0usize;
        for allocation in mcfg.allocations() {
            for bus in allocation.start_bus..=allocation.end_bus {
                for id in 0..=u8::MAX {
                    let address = DeviceAddress::new(allocation.segment, bus, id >> 3, id & 7)
                        .map_err(|_| InvalidRequesterInventory)?;
                    let identity = route_reads.config.read_u32(address, 0).ok_or(ConfigUnavailable)?;
                    if identity == u32::MAX {
                        continue;
                    }
                    let wanted = expected.iter().find(|wanted| wanted.address == address)
                        .ok_or(RequesterMismatch)?;
                    if identity != wanted.vendor_device {
                        return Err(RequesterMismatch);
                    }
                    check_command(route_reads.config, address)?;
                    let unit = self.unit_for_requester(address, &mut route_reads).map_err(RouteNotVerified)?;
                    if unit.register_base != wanted.remapper {
                        return Err(RequesterMismatch);
                    }
                    check_command(route_reads.config, address)?;
                    if route_reads.config.read_u32(address, 0).ok_or(ConfigUnavailable)? != identity {
                        return Err(RequesterMismatch);
                    }
                    seen += 1;
                }
            }
        }
        if seen != expected.len() {
            return Err(RequesterMismatch);
        }
        Ok(())
    }

    /// Reconcile a bounded, read-only PCI scan with the same immutable inputs that matched the
    /// owner's pin. The configuration adapter must map those exact windows,
    /// and the caller must exclude topology changes for the observation.
    pub fn check_pinned_boot_pci_requesters<C: PciConfigSpace, const ALLOCATIONS: usize>(
        &self,
        policy: &PinnedBootPciPolicy<'_, ALLOCATIONS>,
        arena: MemoryRegion,
        config: &mut C,
    ) -> Result<(), BootVtdInventoryError> {
        self.check_boot_pci_requesters(policy.mcfg, arena, policy.expected, config, false)
    }

    /// Reconcile the owner-pinned census and require bus mastering off on
    /// both sides of each route check. This is only a read-only preflight:
    /// the caller must independently hold exclusive configuration ownership,
    /// keep topology stable, and prove outstanding transactions have drained.
    pub fn check_pinned_boot_pci_bus_master_off<C: PciConfigSpace, const ALLOCATIONS: usize>(
        &self,
        policy: &PinnedBootPciPolicy<'_, ALLOCATIONS>,
        arena: MemoryRegion,
        config: &mut C,
    ) -> Result<(), BootVtdInventoryError> {
        self.check_boot_pci_requesters(policy.mcfg, arena, policy.expected, config, true)
    }

    /// Sample the selected, owner-listed PCIe function only after the
    /// complete requester census has found bus mastering off. A clear
    /// Device Status bit is not evidence that posted writes have drained.
    pub fn check_selected_boot_pcie_pending_clear<
        C: PciConfigSpace,
        const ALLOCATIONS: usize,
    >(
        &self,
        policy: &PinnedBootPciPolicy<'_, ALLOCATIONS>,
        arena: MemoryRegion,
        selected: DeviceAddress,
        config: &mut C,
    ) -> Result<BootPciePendingObservation, BootVtdInventoryError> {
        let requester = *policy.expected.iter().find(|entry| entry.address == selected)
            .ok_or(BootVtdInventoryError::RequesterMismatch)?;
        self.check_pinned_boot_pci_bus_master_off(policy, arena, config)?;
        let capability_offset = check_selected_pcie_device_status(requester, config)?;
        Ok(BootPciePendingObservation {
            requester,
            requester_count: policy.expected.len(),
            capability_offset,
        })
    }

    pub fn scopes(&self, unit: &DmarUnit) -> impl Iterator<Item = &DmarDeviceScope> {
        let start = unit.scope_start as usize;
        let end = start + unit.scope_len as usize;
        self.scopes[start..end].iter().flatten()
    }

    pub fn resolve_scope<C: PciConfigSpace>(
        &self,
        segment: u16,
        scope: &DmarDeviceScope,
        config: &mut C,
    ) -> Result<DeviceAddress, DmarError> {
        self.resolve_scope_path(segment, scope, config)
            .map(|(address, _)| address)
    }

    fn resolve_scope_path<C: PciConfigSpace>(
        &self,
        segment: u16,
        scope: &DmarDeviceScope,
        config: &mut C,
    ) -> Result<(DeviceAddress, u8), DmarError> {
        let mut bus = scope.start_bus;
        let mut limit = u8::MAX;
        let path = scope
            .path
            .get(..usize::from(scope.path_len))
            .ok_or(DmarError::InvalidScope)?;
        for (index, element) in path.iter().enumerate() {
            let address = DeviceAddress::new(segment, bus, element.device, element.function)
                .map_err(|_| DmarError::InvalidScope)?;
            let identity = config
                .read_u32(address, 0)
                .ok_or(DmarError::ConfigReadFailed)?;
            if matches!(identity as u16, 0 | u16::MAX) {
                return Err(DmarError::MissingDevice);
            }
            if index + 1 == path.len() {
                return Ok((address, limit));
            }
            (bus, limit) = bridge_window(config, address, limit)?;
        }
        Err(DmarError::InvalidScope)
    }

    fn scope_covers<C: PciConfigSpace>(
        &self,
        segment: u16,
        scope: &DmarDeviceScope,
        requester: DeviceAddress,
        config: &mut C,
    ) -> Result<bool, DmarError> {
        match scope.scope_type {
            1 => Ok(self.resolve_scope(segment, scope, config)? == requester),
            2 => {
                let (bridge, limit) = self.resolve_scope_path(segment, scope, config)?;
                let (secondary, subordinate) = bridge_window(config, bridge, limit)?;
                Ok(requester == bridge || (secondary..=subordinate).contains(&requester.bus()))
            }
            3 | 4 => Ok(false), // Interrupt source, not an enumerated PCI DMA endpoint.
            _ => Err(DmarError::UnsupportedRequesterScope),
        }
    }

    /// Selects the unique DRHD covering `requester`. Explicit device scopes
    /// take precedence over a segment's include-all fallback.
    pub fn unit_for_requester<C: PciConfigSpace>(
        &self,
        requester: DeviceAddress,
        config: &mut C,
    ) -> Result<&DmarUnit, DmarError> {
        let mut explicit = None;
        let mut fallback = None;
        for unit in self
            .units()
            .filter(|unit| unit.segment == requester.segment())
        {
            if unit.include_all && fallback.replace(unit).is_some() {
                return Err(DmarError::AmbiguousUnit);
            }
            for scope in self.scopes(unit) {
                if self.scope_covers(unit.segment, scope, requester, config)?
                    && explicit.replace(unit).is_some()
                {
                    return Err(DmarError::AmbiguousUnit);
                }
            }
        }
        explicit.or(fallback).ok_or(DmarError::NoRemappingUnit)
    }

    pub fn route_for_requester<C: PciConfigSpace>(
        &self,
        requester: DeviceAddress,
        config: &mut C,
    ) -> Result<VtdRequesterRoute, DmarError> {
        let identity = config
            .read_u32(requester, 0)
            .ok_or(DmarError::MissingDevice)?;
        if matches!(identity as u16, 0 | u16::MAX) {
            return Err(DmarError::MissingDevice);
        }
        let unit = self.unit_for_requester(requester, config)?;
        // These routes authorize a single bounded assignment, not auxiliary
        // firmware identity mappings. Reject rather than ignoring an RMRR.
        for region in self
            .reserved_regions()
            .filter(|region| region.segment == requester.segment())
        {
            for scope in self.scopes[region.scope_start..region.scope_end]
                .iter()
                .flatten()
            {
                if self.scope_covers(region.segment, scope, requester, config)? {
                    return Err(DmarError::RequesterNeedsReservedMemory);
                }
            }
        }
        Ok(VtdRequesterRoute {
            requester,
            register_base: unit.register_base,
        })
    }

    fn parse_rmrr(&mut self, bytes: &[u8]) -> Result<(), DmarError> {
        if bytes.len() <= RMRR_HEADER_BYTES || bytes[4..6] != [0, 0] {
            return Err(DmarError::InvalidReservedRegion);
        }
        let segment = read_u16(bytes, 6)?;
        let base =
            PhysAddr::new(read_u64(bytes, 8)?).map_err(|_| DmarError::InvalidReservedRegion)?;
        let end_exclusive = read_u64(bytes, 16)?
            .checked_add(1)
            .filter(|&end| {
                end > base.get()
                    && end.is_multiple_of(PAGE_SIZE)
                    && end <= (1u64 << self.host_address_width)
            })
            .ok_or(DmarError::InvalidReservedRegion)?;
        let scope_start = self.scope_count;
        let mut offset = RMRR_HEADER_BYTES;
        while offset < bytes.len() {
            let scope = next_dmar_scope(bytes, &mut offset)?;
            if !matches!(scope.scope_type, 1 | 2) {
                return Err(DmarError::UnsupportedRequesterScope);
            }
            if self.scope_count == SCOPES {
                return Err(DmarError::ScopeTableFull);
            }
            self.scopes[self.scope_count] = Some(scope);
            self.scope_count += 1;
        }
        // Every reserved region consumed at least one bounded scope.
        self.reserved[self.reserved_count] = Some(DmarReservedRegion {
            segment,
            base,
            end_exclusive,
            scope_start,
            scope_end: self.scope_count,
        });
        self.reserved_count += 1;
        Ok(())
    }

    /// Resolves exactly one live requester through every discovered DRHD and
    /// returns a proof that the resulting route array covers the topology once.
    pub fn complete_routes<C: PciConfigSpace, const ROUTES: usize>(
        &self,
        requesters: [DeviceAddress; ROUTES],
        config: &mut C,
    ) -> Result<CompleteVtdRoutes<ROUTES>, DmarError> {
        if ROUTES == 0 || ROUTES != self.unit_count {
            return Err(DmarError::IncompleteUnitCoverage);
        }
        let first = self.route_for_requester(requesters[0], config)?;
        let mut routes = [first; ROUTES];
        for (index, requester) in requesters.into_iter().enumerate() {
            let route = if index == 0 {
                first
            } else {
                self.route_for_requester(requester, config)?
            };
            if routes[..index]
                .iter()
                .any(|existing| existing.register_base == route.register_base)
            {
                return Err(DmarError::DuplicateUnitCoverage);
            }
            routes[index] = route;
        }
        if self.units().any(|unit| {
            !routes
                .iter()
                .any(|route| route.register_base == unit.register_base)
        }) {
            return Err(DmarError::IncompleteUnitCoverage);
        }
        Ok(CompleteVtdRoutes { routes })
    }

    fn parse_drhd(&mut self, bytes: &[u8]) -> Result<(), DmarError> {
        if bytes.len() < DRHD_HEADER_BYTES {
            return Err(DmarError::Truncated);
        }
        if self.unit_count == UNITS {
            return Err(DmarError::UnitTableFull);
        }
        let include_all = bytes[4] & 1 != 0;
        if bytes[4] & !1 != 0 || bytes[5] != 0 {
            return Err(DmarError::InvalidLength);
        }
        let segment = read_u16(bytes, 6)?;
        let register = read_u64(bytes, 8)?;
        let register_base = PhysAddr::new(register).map_err(|_| DmarError::InvalidRegisterBase)?;
        if register == 0 || !register.is_multiple_of(4096) {
            return Err(DmarError::InvalidRegisterBase);
        }
        if self.units().any(|unit| {
            unit.register_base == register_base
                || (include_all && unit.include_all && unit.segment == segment)
        }) {
            return Err(DmarError::AmbiguousUnit);
        }
        let scope_start = self.scope_count;
        let mut offset = DRHD_HEADER_BYTES;
        while offset < bytes.len() {
            let scope = next_dmar_scope(bytes, &mut offset)?;
            if include_all && matches!(scope.scope_type, 1 | 2) {
                return Err(DmarError::InvalidScope);
            }
            if self.scope_count == SCOPES {
                return Err(DmarError::ScopeTableFull);
            }
            let duplicates_prior_unit = self.units().any(|unit| {
                unit.segment == segment
                    && self
                        .scopes(unit)
                        .any(|existing| same_pci_route(existing, &scope))
            });
            let duplicates_this_unit = self.scopes[scope_start..self.scope_count]
                .iter()
                .flatten()
                .any(|existing| same_pci_route(existing, &scope));
            if duplicates_prior_unit || duplicates_this_unit {
                return Err(DmarError::AmbiguousUnit);
            }
            self.scopes[self.scope_count] = Some(scope);
            self.scope_count += 1;
        }
        self.units[self.unit_count] = Some(DmarUnit {
            segment,
            register_base,
            include_all,
            scope_start: u16::try_from(scope_start).map_err(|_| DmarError::ScopeTableFull)?,
            scope_len: u16::try_from(self.scope_count - scope_start)
                .map_err(|_| DmarError::ScopeTableFull)?,
        });
        self.unit_count += 1;
        Ok(())
    }
}

fn next_dmar_scope(bytes: &[u8], offset: &mut usize) -> Result<DmarDeviceScope, DmarError> {
    let scope_len = *bytes.get(*offset + 1).ok_or(DmarError::Truncated)? as usize;
    if scope_len < DEVICE_SCOPE_HEADER_BYTES + 2 || !scope_len.is_multiple_of(2) {
        return Err(DmarError::InvalidScope);
    }
    let end = offset
        .checked_add(scope_len)
        .ok_or(DmarError::InvalidLength)?;
    let scope = parse_scope(bytes.get(*offset..end).ok_or(DmarError::Truncated)?)?;
    *offset = end;
    Ok(scope)
}

fn bridge_window<C: PciConfigSpace>(
    config: &mut C,
    bridge: DeviceAddress,
    enclosing_limit: u8,
) -> Result<(u8, u8), DmarError> {
    let header = config
        .read_u32(bridge, 0x0c)
        .ok_or(DmarError::ConfigReadFailed)?;
    if (header >> 16) as u8 & 0x7f != 1 {
        return Err(DmarError::NotPciBridge);
    }
    let buses = config
        .read_u32(bridge, 0x18)
        .ok_or(DmarError::ConfigReadFailed)?;
    let [primary, secondary, subordinate, _] = buses.to_le_bytes();
    if primary != bridge.bus()
        || secondary <= primary
        || secondary > subordinate
        || subordinate > enclosing_limit
    {
        return Err(DmarError::InvalidBusRange);
    }
    Ok((secondary, subordinate))
}

fn same_pci_route(left: &DmarDeviceScope, right: &DmarDeviceScope) -> bool {
    left.start_bus == right.start_bus
        && left.path_len == right.path_len
        && left.path[..left.path_len as usize] == right.path[..right.path_len as usize]
}

fn parse_scope(bytes: &[u8]) -> Result<DmarDeviceScope, DmarError> {
    if !(1..=5).contains(&bytes[0]) || bytes[2] != 0 || bytes[3] != 0 {
        return Err(DmarError::InvalidScope);
    }
    let path_len = (bytes.len() - DEVICE_SCOPE_HEADER_BYTES) / 2;
    if path_len == 0 || path_len > MAX_PCI_PATH_DEPTH {
        return Err(if path_len == 0 {
            DmarError::InvalidScope
        } else {
            DmarError::PathTooDeep
        });
    }
    let mut path = [PciPathElement {
        device: 0,
        function: 0,
    }; MAX_PCI_PATH_DEPTH];
    for (index, pair) in bytes[DEVICE_SCOPE_HEADER_BYTES..]
        .as_chunks::<2>()
        .0
        .iter()
        .enumerate()
    {
        if pair[0] > 31 || pair[1] > 7 {
            return Err(DmarError::InvalidScope);
        }
        path[index] = PciPathElement {
            device: pair[0],
            function: pair[1],
        };
    }
    Ok(DmarDeviceScope {
        scope_type: bytes[0],
        enumeration_id: bytes[4],
        start_bus: bytes[5],
        path,
        path_len: path_len as u8,
    })
}

fn read_u16(bytes: &[u8], offset: usize) -> Result<u16, DmarError> {
    let source = bytes.get(offset..offset + 2).ok_or(DmarError::Truncated)?;
    Ok(u16::from_le_bytes([source[0], source[1]]))
}

fn read_u32(bytes: &[u8], offset: usize) -> Result<u32, DmarError> {
    let source = bytes.get(offset..offset + 4).ok_or(DmarError::Truncated)?;
    Ok(u32::from_le_bytes(source.try_into().unwrap()))
}

fn read_u64(bytes: &[u8], offset: usize) -> Result<u64, DmarError> {
    let source = bytes.get(offset..offset + 8).ok_or(DmarError::Truncated)?;
    Ok(u64::from_le_bytes(source.try_into().unwrap()))
}

/// Narrow register boundary for one VT-d remapping hardware unit.
pub trait VtdRegisterIo {
    /// Size of the contiguous, authorized register region starting at offset zero.
    fn register_bytes(&self) -> usize;
    fn read32(&mut self, offset: usize) -> u32;
    fn write32(&mut self, offset: usize, value: u32);
    fn read64(&mut self, offset: usize) -> u64;
    fn write64(&mut self, offset: usize, value: u64);
}

/// Direct volatile MMIO register access for a mapped VT-d register page.
pub struct NativeVtdMmio {
    base: *mut u8,
    bytes: usize,
}

impl NativeVtdMmio {
    /// # Safety
    ///
    /// `base..base + bytes` must be a uniquely controlled, uncached kernel
    /// mapping of one enabled VT-d remapping unit for this object's lifetime.
    pub unsafe fn new(base: *mut u8, bytes: usize) -> Result<Self, VtdError> {
        if base.is_null() || bytes < FIXED_ACCESS_END || !(base as usize).is_multiple_of(8) {
            return Err(VtdError::InvalidRegisterLayout);
        }
        Ok(Self { base, bytes })
    }
}

impl VtdRegisterIo for NativeVtdMmio {
    fn register_bytes(&self) -> usize {
        self.bytes
    }

    fn read32(&mut self, offset: usize) -> u32 {
        if offset > self.bytes.saturating_sub(4) || !offset.is_multiple_of(4) {
            return u32::MAX;
        }
        // SAFETY: construction establishes the mapped MMIO range.
        unsafe { self.base.add(offset).cast::<u32>().read_volatile() }
    }

    fn write32(&mut self, offset: usize, value: u32) {
        if offset > self.bytes.saturating_sub(4) || !offset.is_multiple_of(4) {
            return;
        }
        // SAFETY: construction establishes the mapped MMIO range.
        unsafe { self.base.add(offset).cast::<u32>().write_volatile(value) };
    }

    fn read64(&mut self, offset: usize) -> u64 {
        if offset > self.bytes.saturating_sub(8) || !offset.is_multiple_of(8) {
            return u64::MAX;
        }
        // SAFETY: construction establishes the mapped MMIO range; the bounds
        // and alignment checks above constrain this 64-bit register access.
        unsafe { self.base.add(offset).cast::<u64>().read_volatile() }
    }

    fn write64(&mut self, offset: usize, value: u64) {
        if offset > self.bytes.saturating_sub(8) || !offset.is_multiple_of(8) {
            return;
        }
        // SAFETY: same mapped-range invariant as `read64`.
        unsafe { self.base.add(offset).cast::<u64>().write_volatile(value) };
    }
}

/// Register-based global context-cache and IOTLB invalidation.
pub struct VtdInvalidator<R> {
    registers: R,
    iotlb_offset: usize,
    fault_offset: usize,
    fault_records: u16,
    register_pages: u64,
    poll_limit: u32,
}

impl<R: VtdRegisterIo> VtdInvalidator<R> {
    pub fn new(mut registers: R, poll_limit: u32) -> Result<Self, VtdError> {
        if poll_limit == 0 {
            return Err(VtdError::InvalidRegisterLayout);
        }
        let register_bytes = registers.register_bytes();
        if register_bytes < FIXED_ACCESS_END {
            return Err(VtdError::InsufficientRegisterAperture);
        }
        let capability = registers.read64(CAP_OFFSET);
        let ecap = registers.read64(ECAP_OFFSET);
        let layout = VtdRegisterLayout::from_capabilities(capability, ecap)?;
        layout.require_aperture(register_bytes)?;
        Ok(Self {
            registers,
            iotlb_offset: layout.iotlb_offset,
            fault_offset: layout.fault_offset,
            fault_records: layout.fault_records,
            register_pages: layout.pages(),
            poll_limit,
        })
    }

    fn wait_clear(&mut self, offset: usize) -> Result<u64, VtdError> {
        let mut remaining = self.poll_limit;
        while remaining != 0 {
            let value = self.registers.read64(offset);
            if value & COMMAND_PENDING == 0 {
                return Ok(value);
            }
            core::hint::spin_loop();
            remaining -= 1;
        }
        Err(VtdError::Busy)
    }

    pub fn ready(&mut self) -> Result<(), VtdError> {
        self.require_healthy()?;
        self.wait_clear(CCMD_OFFSET)?;
        self.wait_clear(self.iotlb_offset)?;
        Ok(())
    }

    pub(super) fn table_walks_coherent(&mut self) -> bool {
        self.registers.read64(ECAP_OFFSET) & 1 != 0
    }

    pub(super) fn ready_for_dma_drain(
        &mut self,
        explicit_writeback: bool,
    ) -> Result<bool, VtdError> {
        // The bounded aperture backend requires explicit read/write drain
        // support; other capability profiles are not admitted here.
        if self.registers.read64(CAP_OFFSET) & CAP_EXPLICIT_DRAIN != CAP_EXPLICIT_DRAIN {
            return Err(VtdError::DrainUnsupported);
        }

        // Without snooping page walks, every edited line must be written
        // back by the trusted table-memory backend before invalidation.
        let needs_writeback = !self.table_walks_coherent();
        if (self.registers.read32(0) >> 4) & 0xf >= 6
            || (needs_writeback && !explicit_writeback)
            || self.registers.read32(GSTS_OFFSET) & (1 << 26) != 0
        {
            return Err(VtdError::ApertureInvalidationUnsupported);
        }
        self.ready()?;
        Ok(needs_writeback)
    }

    /// Starts only a pristine legacy remapper. Does not enable any requester.
    ///
    /// # Safety
    ///
    /// The caller exclusively owns the exact verified IO mapping represented
    /// by this invalidator, independently bound to register_base. Every
    /// requester in the complete remapping scope must remain quiesced with
    /// bus mastering off. The prepared root must stay pinned and unchanged
    /// throughout activation until controlled teardown. On Uncertain, retain
    /// those guarantees until recovery proves safety. Verify firmware reserved
    /// ranges and all platform preconditions independently.
    pub(super) unsafe fn activate_cold_legacy_root(
        &mut self,
        register_base: PhysAddr,
        prepared: PreparedColdVtdRoot,
    ) -> Result<(), ColdVtdActivationError> {
        let root = prepared.root().get();
        let end = root.checked_add(SINGLE_REQUESTER_VTD_TABLE_PAGES as u64 * PAGE_SIZE);
        if prepared.register_base() != register_base
            || root == 0
            || end.is_none_or(|end| end > (1u64 << 32))
        {
            return Err(ColdVtdActivationError::Rejected(VtdError::ColdUnsupported));
        }
        self.activate_cold_legacy_root_inner(root)
    }

    fn activate_cold_legacy_root_inner(&mut self, root: u64) -> Result<(), ColdVtdActivationError> {
        use ColdVtdActivationError::{Rejected, Uncertain};
        self.require_stable_cold_state().map_err(Rejected)?;

        self.registers.write64(RTADDR_OFFSET, root);
        if self.registers.read64(RTADDR_OFFSET) != root {
            return Err(Uncertain(VtdError::InvalidCompletion));
        }
        self.registers
            .write32(GCMD_OFFSET, GSTS_ROOT_POINTER_ACTIVE);
        self.wait_exact_cold_status(0, GSTS_ROOT_POINTER_ACTIVE)
            .map_err(Uncertain)?;
        self.invalidate_global().map_err(Uncertain)?;
        if self.registers.read64(RTADDR_OFFSET) != root
            || self.registers.read32(GSTS_OFFSET) != GSTS_ROOT_POINTER_ACTIVE
        {
            return Err(Uncertain(VtdError::InvalidCompletion));
        }
        self.registers
            .write32(GCMD_OFFSET, GSTS_TRANSLATION_ENABLED);
        self.wait_exact_cold_status(
            GSTS_ROOT_POINTER_ACTIVE,
            GSTS_ROOT_POINTER_ACTIVE | GSTS_TRANSLATION_ENABLED,
        )
        .map_err(Uncertain)?;
        self.require_healthy().map_err(Uncertain)?;
        if self.registers.read64(RTADDR_OFFSET) != root {
            return Err(Uncertain(VtdError::InvalidCompletion));
        }
        Ok(())
    }

    /// Read-only pre-write gate. This does not grant ownership or prove DMA
    /// isolation; the activation caller must already have quiesced requesters.
    fn require_stable_cold_state(&mut self) -> Result<(), VtdError> {
        let mut read = || {
            let revision = self.registers.read32(0);
            let cap = self.registers.read64(CAP_OFFSET);
            let ecap = self.registers.read64(ECAP_OFFSET);
            if !(1..6).contains(&((revision >> 4) & 0xf))
                || cap & (1 << 10) == 0
                || cap & (1 << 4) != 0
            {
                return Err(VtdError::ColdUnsupported);
            }
            if cap & CAP_EXPLICIT_DRAIN != CAP_EXPLICIT_DRAIN {
                return Err(VtdError::DrainUnsupported);
            }
            let layout = VtdRegisterLayout::from_capabilities(cap, ecap)?;
            layout.require_aperture(self.registers.register_bytes())?;
            if layout.iotlb_offset != self.iotlb_offset
                || layout.fault_offset != self.fault_offset
                || layout.fault_records != self.fault_records
            {
                return Err(VtdError::ColdStateChanged);
            }
            // Do not follow RTADDR or touch any capability-derived offset until
            // the current geometry agrees with the bound register layout.
            if self.registers.read32(GSTS_OFFSET) != 0 || self.registers.read64(RTADDR_OFFSET) != 0 {
                return Err(VtdError::ColdNotReset);
            }
            if self.registers.read32(FSTS_OFFSET) & FAULT_STATUS_MASK != 0 {
                return Err(VtdError::FaultPending);
            }
            let context = self.registers.read64(CCMD_OFFSET);
            let iotlb = self.registers.read64(self.iotlb_offset);
            if (context | iotlb) & COMMAND_PENDING != 0 {
                return Err(VtdError::Busy);
            }
            Ok((revision, cap, ecap, context, iotlb))
        };
        let first = read()?;
        if first != read()? {
            return Err(VtdError::ColdStateChanged);
        }
        Ok(())
    }

    fn wait_exact_cold_status(&mut self, pending: u32, expected: u32) -> Result<(), VtdError> {
        for _ in 0..self.poll_limit {
            let status = self.registers.read32(GSTS_OFFSET);
            if status == expected {
                return Ok(());
            }
            if status != pending {
                return Err(VtdError::InvalidCompletion);
            }
            core::hint::spin_loop();
        }
        Err(VtdError::Busy)
    }

    pub fn invalidate_global(&mut self) -> Result<(), VtdError> {
        self.registers
            .write64(CCMD_OFFSET, COMMAND_PENDING | CCMD_GLOBAL_GRANULARITY);
        let context = self.wait_clear(CCMD_OFFSET)?;
        if (context >> CCMD_ACTUAL_SHIFT) & ACTUAL_MASK != 1 {
            return Err(VtdError::InvalidCompletion);
        }

        self.registers.write64(
            self.iotlb_offset,
            COMMAND_PENDING | IOTLB_GLOBAL_GRANULARITY | IOTLB_DRAIN_READS | IOTLB_DRAIN_WRITES,
        );
        let iotlb = self.wait_clear(self.iotlb_offset)?;
        if (iotlb >> IOTLB_ACTUAL_SHIFT) & ACTUAL_MASK != 1 {
            return Err(VtdError::InvalidCompletion);
        }
        self.require_healthy()
    }

    pub fn snapshot_fault(&mut self) -> Option<VtdFaultSnapshot> {
        let status = self.registers.read32(FSTS_OFFSET);
        if status & FAULT_STATUS_MASK == 0 {
            return None;
        }
        let index = ((status >> 8) & 0xff) as u8;
        if status & (1 << 1) == 0 || u16::from(index) >= self.fault_records {
            return Some(VtdFaultSnapshot {
                status,
                record_index: index,
                requester_id: 0,
                reason: 0,
                read: false,
                address: 0,
                record_high: 0,
            });
        }
        let offset = self.fault_offset + usize::from(index) * 16;
        let high = self.registers.read64(offset + 8);
        if high & FAULT_VALID == 0 {
            return Some(VtdFaultSnapshot {
                status,
                record_index: index,
                requester_id: 0,
                reason: 0,
                read: false,
                address: 0,
                record_high: 0,
            });
        }
        let low = self.registers.read64(offset);
        if self.registers.read64(offset + 8) != high {
            return Some(VtdFaultSnapshot {
                status,
                record_index: index,
                requester_id: 0,
                reason: 0,
                read: false,
                address: 0,
                record_high: 0,
            });
        }
        Some(VtdFaultSnapshot {
            status,
            record_index: index,
            requester_id: high as u16,
            reason: (high >> 32) as u8,
            read: high & (1 << 62) != 0,
            address: low & VTD_ADDRESS_MASK,
            record_high: high,
        })
    }

    pub fn acknowledge_fault(&mut self, snapshot: VtdFaultSnapshot) -> Result<(), VtdError> {
        if snapshot.record_high != 0 {
            let offset = self.fault_offset + usize::from(snapshot.record_index) * 16 + 8;
            if self.registers.read64(offset) != snapshot.record_high {
                return Err(VtdError::FaultChanged);
            }
            self.registers.write64(offset, FAULT_VALID);
        }
        self.registers.write32(FSTS_OFFSET, snapshot.status & 0xfd);
        Ok(())
    }

    fn require_healthy(&mut self) -> Result<(), VtdError> {
        if self.registers.read32(FSTS_OFFSET) & FAULT_STATUS_MASK == 0 {
            Ok(())
        } else {
            Err(VtdError::FaultPending)
        }
    }

    pub fn into_registers(self) -> R {
        self.registers
    }

    pub const fn register_pages(&self) -> u64 {
        self.register_pages
    }

    pub fn active_legacy_root(&mut self) -> Result<u64, VtdError> {
        let status = self.registers.read32(GSTS_OFFSET);
        if status & GSTS_TRANSLATION_ENABLED == 0 {
            return Err(VtdError::TranslationDisabled);
        }
        if status & GSTS_ROOT_POINTER_ACTIVE == 0 {
            return Err(VtdError::RootPointerInactive);
        }
        let root = self.registers.read64(RTADDR_OFFSET);
        if root & 0xc00 != 0 {
            return Err(VtdError::UnsupportedRootMode);
        }
        if root & !(VTD_ADDRESS_MASK | 0xc00) != 0
            || root & 0x3ff != 0
            || root & VTD_ADDRESS_MASK == 0
        {
            return Err(VtdError::InvalidRootAddress);
        }
        Ok(root)
    }
}

/// One live second-level VT-d leaf coupled to its invalidation unit.
pub struct VtdDmaIsolation<'a, R> {
    physical: PhysAddr,
    leaf: &'a mut u64,
    invalidator: VtdInvalidator<R>,
}

impl<'a, R: VtdRegisterIo> VtdDmaIsolation<'a, R> {
    /// # Safety
    ///
    /// `leaf` must uniquely reference the live 4 KiB VT-d second-level leaf
    /// mapping `physical`, and `invalidator` must control every remapping unit
    /// through which a device can reach that granule. Table walks must be
    /// coherent; this single-granule adapter has no explicit writeback.
    pub unsafe fn new(
        physical: PhysAddr,
        leaf: &'a mut u64,
        invalidator: VtdInvalidator<R>,
    ) -> Result<Self, VtdError> {
        if *leaf & VTD_LARGE_PAGE != 0 || *leaf & VTD_ADDRESS_MASK != physical.get() {
            return Err(VtdError::InvalidLeaf);
        }
        Ok(Self {
            physical,
            leaf,
            invalidator,
        })
    }

    pub fn into_parts(self) -> (&'a mut u64, VtdInvalidator<R>) {
        (self.leaf, self.invalidator)
    }

    fn preflight(&mut self, physical: PhysAddr) -> Result<(), VtdError> {
        if physical != self.physical {
            return Err(VtdError::WrongGranule);
        }
        self.invalidator.ready()
    }

    fn revoke_leaf(&mut self) {
        clear_dma_leaf_permissions(self.leaf);
    }

    fn invalidate_after_revoke(&mut self) -> Result<(), VtdError> {
        self.invalidator.invalidate_global()
    }
}

pub(super) fn clear_dma_leaf_permissions(leaf: &mut u64) {
    update_dma_leaf(leaf, None);
}

pub(super) fn write_dma_leaf(leaf: &mut u64, value: u64) {
    update_dma_leaf(leaf, Some(value));
}

fn update_dma_leaf(leaf: &mut u64, replacement: Option<u64>) {
    // SAFETY: exclusive pinned table backing is represented by the live
    // mutable entry. No other software may change it concurrently.
    unsafe {
        let value =
            replacement.unwrap_or_else(|| core::ptr::read_volatile(leaf) & !VTD_PERMISSION_MASK);
        core::ptr::write_volatile(leaf, value)
    };
    compiler_fence(Ordering::SeqCst);
}

impl<R: VtdRegisterIo> DmaIsolation for VtdDmaIsolation<'_, R> {
    fn deny_and_invalidate(&mut self, physical: PhysAddr) -> GranuleHardwareOutcome {
        if self.preflight(physical).is_err() {
            return GranuleHardwareOutcome::Rejected;
        }
        self.revoke_leaf();
        if self.invalidate_after_revoke().is_err() {
            GranuleHardwareOutcome::FailStop
        } else {
            GranuleHardwareOutcome::Applied
        }
    }
}

/// Coordinates revocation of one granule across every VT-d remapping unit that
/// can route DMA to it.
pub struct VtdDmaSet<'a, R, const UNITS: usize> {
    physical: PhysAddr,
    units: [Option<VtdDmaIsolation<'a, R>>; UNITS],
    count: usize,
}

impl<'a, R: VtdRegisterIo, const UNITS: usize> VtdDmaSet<'a, R, UNITS> {
    pub fn new(physical: PhysAddr) -> Self {
        Self {
            physical,
            units: core::array::from_fn(|_| None),
            count: 0,
        }
    }

    /// # Safety
    ///
    /// Every pushed unit must be a distinct remapping unit, and the completed
    /// set must contain every unit through which any requester can reach this
    /// granule. The caller must not execute a transition until the set is
    /// complete according to the checked DMAR/PCI topology.
    pub unsafe fn push(&mut self, unit: VtdDmaIsolation<'a, R>) -> Result<(), VtdError> {
        if unit.physical != self.physical {
            return Err(VtdError::WrongGranule);
        }
        if self.count == UNITS {
            return Err(VtdError::UnitTableFull);
        }
        self.units[self.count] = Some(unit);
        self.count += 1;
        Ok(())
    }

    pub fn len(&self) -> usize {
        self.count
    }

    pub fn is_empty(&self) -> bool {
        self.count == 0
    }

    pub fn into_units(self) -> [Option<VtdDmaIsolation<'a, R>>; UNITS] {
        self.units
    }
}

impl<R: VtdRegisterIo, const UNITS: usize> DmaIsolation for VtdDmaSet<'_, R, UNITS> {
    fn deny_and_invalidate(&mut self, physical: PhysAddr) -> GranuleHardwareOutcome {
        if physical != self.physical || self.is_empty() {
            return GranuleHardwareOutcome::Rejected;
        }
        if self.units[..self.count]
            .iter_mut()
            .flatten()
            .any(|unit| unit.preflight(physical).is_err())
        {
            return GranuleHardwareOutcome::Rejected;
        }
        for unit in self.units[..self.count].iter_mut().flatten() {
            unit.revoke_leaf();
        }
        let mut failed = false;
        for unit in self.units[..self.count].iter_mut().flatten() {
            failed |= unit.invalidate_after_revoke().is_err();
        }
        if failed {
            GranuleHardwareOutcome::FailStop
        } else {
            GranuleHardwareOutcome::Applied
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct ColdRegisters {
        root: u64,
        status: u32,
        cap: u64,
        ecap: u64,
        fault: u32,
        sample_count: u8,
        change_on_second_sample: bool,
        ecmd: u64,
        iotlb: u64,
        operations: [u8; 5],
        count: usize,
        stall: u8,
    }

    impl ColdRegisters {
        fn reset() -> Self {
            Self {
                root: 0,
                status: 0,
                cap: (1 << 10) | (3 << 54),
                ecap: 0x20 << 8,
                fault: 0,
                sample_count: 0,
                change_on_second_sample: false,
                ecmd: 0,
                iotlb: 0,
                operations: [0; 5],
                count: 0,
                stall: 0,
            }
        }

        fn record(&mut self, stage: u8) {
            self.operations[self.count] = stage;
            self.count += 1;
        }
    }

    impl VtdRegisterIo for ColdRegisters {
        fn register_bytes(&self) -> usize {
            0x1000
        }
        fn read32(&mut self, offset: usize) -> u32 {
            match offset {
                0 => {
                    self.sample_count += 1;
                    0x10
                }
                GSTS_OFFSET => self.status,
                FSTS_OFFSET => self.fault,
                _ => panic!("unexpected cold read32"),
            }
        }
        fn read64(&mut self, offset: usize) -> u64 {
            match offset {
                CAP_OFFSET => self.cap | (0x40 << 24),
                ECAP_OFFSET => {
                    self.ecap | u64::from(self.change_on_second_sample && self.sample_count == 2)
                }
                RTADDR_OFFSET => self.root,
                CCMD_OFFSET => self.ecmd,
                0x208 => self.iotlb,
                _ => panic!("unexpected cold read64"),
            }
        }
        fn write32(&mut self, offset: usize, value: u32) {
            assert_eq!(offset, GCMD_OFFSET);
            if value == GSTS_ROOT_POINTER_ACTIVE {
                assert_eq!(self.status, 0);
                assert_ne!(self.root, 0);
                self.record(2);
                if self.stall != 2 {
                    self.status = GSTS_ROOT_POINTER_ACTIVE;
                }
            } else {
                assert_eq!(value, GSTS_TRANSLATION_ENABLED);
                assert_eq!(self.status, GSTS_ROOT_POINTER_ACTIVE);
                assert_eq!(self.operations[..self.count], [1, 2, 3, 4]);
                self.record(5);
                if self.stall != 5 {
                    self.status |= GSTS_TRANSLATION_ENABLED;
                }
            }
        }
        fn write64(&mut self, offset: usize, value: u64) {
            match offset {
                RTADDR_OFFSET => {
                    self.record(1);
                    if self.stall != 1 {
                        self.root = value;
                    }
                }
                CCMD_OFFSET => {
                    assert_eq!(value, COMMAND_PENDING | CCMD_GLOBAL_GRANULARITY);
                    self.record(3);
                    self.ecmd = if self.stall == 3 {
                        value
                    } else {
                        1 << CCMD_ACTUAL_SHIFT
                    };
                }
                0x208 => {
                    assert_eq!(
                        value,
                        COMMAND_PENDING
                            | IOTLB_GLOBAL_GRANULARITY
                            | IOTLB_DRAIN_READS
                            | IOTLB_DRAIN_WRITES
                    );
                    self.record(4);
                    self.iotlb = if self.stall == 4 {
                        value
                    } else {
                        1 << IOTLB_ACTUAL_SHIFT
                    };
                }
                _ => panic!("unexpected cold write64"),
            }
        }
    }

    #[test]
    fn cold_root_activates_after_acknowledged_pointer_and_draining_invalidation() {
        let mut unit = VtdInvalidator::new(ColdRegisters::reset(), 3).unwrap();
        assert_eq!(unit.activate_cold_legacy_root_inner(0x20_0000), Ok(()));
        let registers = unit.into_registers();
        assert_eq!(registers.operations, [1, 2, 3, 4, 5]);
        assert_eq!(registers.root, 0x20_0000);
        assert_eq!(
            registers.status,
            GSTS_ROOT_POINTER_ACTIVE | GSTS_TRANSLATION_ENABLED
        );
    }

    #[test]
    fn cold_root_rejects_unsafe_initial_state_and_quarantines_partial_activation() {
        use ColdVtdActivationError::{Rejected, Uncertain};
        for stage in 1u8..=5 {
            let mut registers = ColdRegisters::reset();
            registers.stall = stage;
            let mut unit = VtdInvalidator::new(registers, 3).unwrap();
            assert_eq!(
                unit.activate_cold_legacy_root_inner(0x20_0000),
                Err(Uncertain(if stage == 1 {
                    VtdError::InvalidCompletion
                } else {
                    VtdError::Busy
                }))
            );
            assert_eq!(unit.into_registers().count, usize::from(stage));
        }
        for (status, root, cap, expected) in [
            (
                GSTS_TRANSLATION_ENABLED,
                0,
                (1 << 10) | (3 << 54),
                VtdError::ColdNotReset,
            ),
            (1 << 26, 0, (1 << 10) | (3 << 54), VtdError::ColdNotReset),
            (0, 0x40_0000, (1 << 10) | (3 << 54), VtdError::ColdNotReset),
            (
                0,
                0,
                (1 << 10) | (3 << 54) | (1 << 4),
                VtdError::ColdUnsupported,
            ),
            (0, 0, 1 << 10, VtdError::DrainUnsupported),
        ] {
            let mut registers = ColdRegisters::reset();
            registers.status = status;
            registers.root = root;
            registers.cap = cap;
            let mut unit = VtdInvalidator::new(registers, 3).unwrap();
            assert_eq!(
                unit.activate_cold_legacy_root_inner(0x20_0000),
                Err(Rejected(expected))
            );
            assert_eq!(unit.into_registers().count, 0);
        }
    }

    #[test]
    fn cold_activation_rejects_changed_layout_faults_and_inflight_commands_without_writes() {
        use ColdVtdActivationError::Rejected;
        for (scenario, expected) in [
            (0, VtdError::ColdStateChanged),
            (1, VtdError::ColdStateChanged),
            (2, VtdError::FaultPending),
            (3, VtdError::Busy),
            (4, VtdError::Busy),
        ] {
            let mut unit = VtdInvalidator::new(ColdRegisters::reset(), 3).unwrap();
            match scenario {
                0 => unit.registers.ecap = 0x30 << 8,
                1 => unit.registers.change_on_second_sample = true,
                2 => unit.registers.fault = 1,
                3 => unit.registers.ecmd = COMMAND_PENDING,
                _ => unit.registers.iotlb = COMMAND_PENDING,
            }
            assert_eq!(unit.activate_cold_legacy_root_inner(0x20_0000), Err(Rejected(expected)));
            assert_eq!(unit.into_registers().count, 0);
        }
    }

    struct Registers {
        values: [u64; 130],
        fail_iotlb: bool,
        fault_on_iotlb: bool,
        fault_status: u32,
    }

    impl Registers {
        fn new(fail_iotlb: bool) -> Self {
            let mut values = [0; 130];
            values[CAP_OFFSET / 8] = 0x40 << 24;
            values[ECAP_OFFSET / 8] = 0x20 << 8;
            Self {
                values,
                fail_iotlb,
                fault_on_iotlb: false,
                fault_status: 0,
            }
        }
    }

    impl VtdRegisterIo for Registers {
        fn register_bytes(&self) -> usize {
            size_of_val(&self.values)
        }

        fn read32(&mut self, offset: usize) -> u32 {
            if offset == FSTS_OFFSET {
                self.fault_status
            } else {
                self.values[offset / 8] as u32
            }
        }

        fn write32(&mut self, offset: usize, value: u32) {
            if offset == FSTS_OFFSET {
                self.fault_status &= !value;
            }
        }

        fn read64(&mut self, offset: usize) -> u64 {
            let value = self.values[offset / 8];
            if !matches!(offset, CCMD_OFFSET | 0x208) || value & COMMAND_PENDING == 0 {
                return value;
            }
            if self.fail_iotlb && offset == 0x208 {
                return value;
            }
            let completed = if offset == CCMD_OFFSET {
                (value & !COMMAND_PENDING) | (1 << CCMD_ACTUAL_SHIFT)
            } else {
                if self.fault_on_iotlb {
                    self.fault_status |= 1 << 6;
                }
                (value & !COMMAND_PENDING) | (1 << IOTLB_ACTUAL_SHIFT)
            };
            self.values[offset / 8] = completed;
            completed
        }

        fn write64(&mut self, offset: usize, value: u64) {
            if offset >= 0x400 && offset % 16 == 8 && value & FAULT_VALID != 0 {
                self.values[offset / 8] &= !FAULT_VALID;
                self.fault_status &= !(1 << 1);
            } else {
                self.values[offset / 8] = value;
            }
        }
    }

    fn finalize_table(table: &mut [u8]) {
        table[9] = 0;
        let sum = table.iter().fold(0u8, |sum, byte| sum.wrapping_add(*byte));
        table[9] = 0u8.wrapping_sub(sum);
    }

    fn dmar() -> [u8; 72] {
        let mut table = [0u8; 72];
        table[..4].copy_from_slice(b"DMAR");
        table[4..8].copy_from_slice(&72u32.to_le_bytes());
        table[36] = 47;
        table[48..50].copy_from_slice(&0u16.to_le_bytes());
        table[50..52].copy_from_slice(&24u16.to_le_bytes());
        table[52] = 1;
        table[54..56].copy_from_slice(&0u16.to_le_bytes());
        table[56..64].copy_from_slice(&0xfed9_0000u64.to_le_bytes());
        table[64..72].copy_from_slice(&[3, 8, 0, 0, 0, 2, 3, 0]);
        finalize_table(&mut table);
        table
    }

    fn routing_dmar() -> [u8; 90] {
        let mut table = [0u8; 90];
        table[..4].copy_from_slice(b"DMAR");
        table[4..8].copy_from_slice(&90u32.to_le_bytes());
        table[36] = 47;
        table[48..50].copy_from_slice(&0u16.to_le_bytes());
        table[50..52].copy_from_slice(&26u16.to_le_bytes());
        table[54..56].copy_from_slice(&0u16.to_le_bytes());
        table[56..64].copy_from_slice(&0xfed9_0000u64.to_le_bytes());
        table[64..74].copy_from_slice(&[1, 10, 0, 0, 0, 2, 3, 0, 1, 0]);
        table[74..76].copy_from_slice(&0u16.to_le_bytes());
        table[76..78].copy_from_slice(&16u16.to_le_bytes());
        table[78] = 1;
        table[80..82].copy_from_slice(&0u16.to_le_bytes());
        table[82..90].copy_from_slice(&0xfeda_0000u64.to_le_bytes());
        finalize_table(&mut table);
        table
    }

    fn mcfg() -> [u8; 60] {
        let mut table = [0u8; 60];
        table[..4].copy_from_slice(b"MCFG");
        table[4..8].copy_from_slice(&60u32.to_le_bytes());
        table[44..52].copy_from_slice(&0xe000_0000u64.to_le_bytes());
        table[52..54].copy_from_slice(&0u16.to_le_bytes());
        table[54] = 0x20;
        table[55] = 0x2f;
        finalize_table(&mut table);
        table
    }

    fn host_arena(base: u64, pages: u64) -> MemoryRegion {
        MemoryRegion::new(PhysAddr::new(base).unwrap(), pages, MemoryKind::BootHostTables).unwrap()
    }

    #[test]
    fn boot_pci_policy_pin_binds_exact_windows_and_requesters() {
        use BootVtdInventoryError::*;
        let mut wire = mcfg();
        let windows = McfgTopology::<1>::parse(&wire).unwrap();
        let requester = BootPciRequester {
            address: DeviceAddress::new(0, 0x20, 3, 7).unwrap(),
            vendor_device: 0x1234_8086,
            remapper: PhysAddr::new(0xfed9_0000).unwrap(),
        };
        let records = [requester];
        let pin = PinnedBootPciPolicy::digest(&windows, &records).unwrap();
        assert!(PinnedBootPciPolicy::bind(pin, &windows, &records).is_ok());
        assert_eq!(PinnedBootPciPolicy::bind([0; 64], &windows, &records).unwrap_err(), PolicyPinMismatch);
        for changed in [
            BootPciRequester { vendor_device: 0x1235_8086, ..requester },
            BootPciRequester { remapper: PhysAddr::new(0xfeda_0000).unwrap(), ..requester },
            BootPciRequester { address: DeviceAddress::new(0, 0x20, 3, 6).unwrap(), ..requester },
        ] {
            assert_eq!(PinnedBootPciPolicy::bind(pin, &windows, &[changed]).unwrap_err(), PolicyPinMismatch);
        }
        wire[44..52].copy_from_slice(&0xd000_0000u64.to_le_bytes());
        finalize_table(&mut wire);
        let changed_windows = McfgTopology::<1>::parse(&wire).unwrap();
        assert_eq!(
            PinnedBootPciPolicy::bind(pin, &changed_windows, &records).unwrap_err(),
            PolicyPinMismatch,
        );
        let earlier = BootPciRequester {
            address: DeviceAddress::new(0, 0x20, 3, 6).unwrap(), ..requester
        };
        assert_eq!(
            PinnedBootPciPolicy::digest(&windows, &[requester, earlier]),
            Err(InvalidRequesterInventory),
        );
        assert_eq!(
            PinnedBootPciPolicy::digest(&windows, &[requester, requester]),
            Err(InvalidRequesterInventory),
        );
    }

    #[test]
    fn boot_pci_policy_wire_is_canonical_and_failures_leave_scratch_untouched() {
        use BootVtdInventoryError::*;
        let mcfg = McfgTopology::<1>::parse(&mcfg()).unwrap();
        let requester = BootPciRequester {
            address: DeviceAddress::new(0, 0x20, 3, 7).unwrap(),
            vendor_device: 0x1234_8086,
            remapper: PhysAddr::new(0xfed9_0000).unwrap(),
        };
        let later = BootPciRequester {
            address: DeviceAddress::new(0, 0x20, 4, 0).unwrap(), ..requester
        };
        let expected = [requester, later];
        let mut output = [0xa5; 128];
        let length = PinnedBootPciPolicy::encode(&mcfg, &expected, &mut output).unwrap();
        let pin = PinnedBootPciPolicy::digest(&mcfg, &expected).unwrap();
        assert_eq!(mrml_crypto::Sha3_512::digest(&output[..length]), pin);
        assert!(output[length..].iter().all(|&byte| byte == 0xa5));
        let mut scratch = [later; 3];
        for end in 0..length {
            assert!(PinnedBootPciPolicy::decode_pinned(pin, &mcfg, &output[..end], &mut scratch).is_err());
        }
        assert!(PinnedBootPciPolicy::decode_pinned(pin, &mcfg, &output[..length + 1], &mut scratch).is_err());
        assert_eq!(
            PinnedBootPciPolicy::decode_pinned([1; 64], &mcfg, &output[..length], &mut scratch)
                .unwrap_err(),
            PolicyPinMismatch,
        );
        let mut bad = output;
        bad[length - 8] |= 1; // Invalid remapper address in the final record.
        let bad_pin = mrml_crypto::Sha3_512::digest(&bad[..length]);
        assert_eq!(
            PinnedBootPciPolicy::decode_pinned(bad_pin, &mcfg, &bad[..length], &mut scratch)
                .unwrap_err(),
            InvalidRequesterInventory,
        );
        assert_eq!(scratch, [later; 3]);
        let checked = PinnedBootPciPolicy::decode_pinned(pin, &mcfg, &output[..length], &mut scratch)
            .unwrap();
        assert_eq!(checked.expected, &expected);
        assert_eq!(scratch[2], later);
        let before = output;
        assert!(PinnedBootPciPolicy::encode(&mcfg, &expected, &mut output[..length - 1]).is_err());
        assert_eq!(output, before);
    }

    #[test]
    fn boot_requester_census_checks_explicit_scope_and_all_functions() {
        use BootVtdInventoryError::*;
        struct Census {
            ids: [Option<u32>; 2],
            reads: usize,
            replacement: Option<u32>,
        }
        impl PciConfigSpace for Census {
            fn read_u32(&mut self, address: DeviceAddress, offset: u16) -> Option<u32> {
                assert_eq!(offset, 0);
                if address.bus() == 0x20 && address.device() == 3 && address.function() == 7 {
                    self.reads += 1;
                    if self.reads == 3 && self.replacement.is_some() {
                        return self.replacement;
                    }
                    self.ids[0]
                } else if address.bus() == 0x2f && address.device() == 31 && address.function() == 7 {
                    self.ids[1]
                } else {
                    Some(u32::MAX)
                }
            }
        }
        let mut table = dmar();
        table[52] = 0;
        table[64..72].copy_from_slice(&[1, 8, 0, 0, 0, 0x20, 3, 7]);
        finalize_table(&mut table);
        let dmar = DmarTopology::<1, 1>::parse(&table).unwrap();
        let mcfg = McfgTopology::<1>::parse(&mcfg()).unwrap();
        let arena = host_arena(0x20_0000, 256);
        assert_eq!(dmar.boot_vtd_inventory(&mcfg, arena).unwrap_err(), UncoveredSegment);
        let expected = BootPciRequester {
            address: DeviceAddress::new(0, 0x20, 3, 7).unwrap(),
            vendor_device: 0x1234_8086,
            remapper: PhysAddr::new(0xfed9_0000).unwrap(),
        };
        let check = |expected: &[BootPciRequester], observed, extra, replacement| {
            dmar.check_boot_pci_requesters(
                &mcfg, arena, expected, &mut Census {
                    ids: [observed, extra], reads: 0, replacement,
                }, false,
            )
        };
        let absent = Some(u32::MAX);
        let identity = Some(expected.vendor_device);
        assert_eq!(check(&[expected], identity, absent, None), Ok(()));
        let records = [expected];
        let pin = PinnedBootPciPolicy::digest(&mcfg, &records).unwrap();
        let policy = PinnedBootPciPolicy::bind(pin, &mcfg, &records).unwrap();
        let mut source = Census { ids: [identity, absent], reads: 0, replacement: None };
        assert_eq!(dmar.check_pinned_boot_pci_requesters(&policy, arena, &mut source), Ok(()));
        assert_eq!(check(&[expected], absent, absent, None), Err(RequesterMismatch));
        assert_eq!(check(&[expected], identity, identity, None), Err(RequesterMismatch));
        assert_eq!(check(&[expected], identity, None, None), Err(ConfigUnavailable));
        assert_eq!(check(&[expected], identity, absent, absent), Err(RequesterMismatch));
        assert_eq!(check(&[expected, expected], identity, absent, None), Err(InvalidRequesterInventory));
        let wrong = BootPciRequester { remapper: PhysAddr::new(0xfeda_0000).unwrap(), ..expected };
        assert_eq!(check(&[wrong], identity, absent, None), Err(RequesterMismatch));
        let extra = BootPciRequester {
            address: DeviceAddress::new(0, 0x2f, 31, 7).unwrap(), ..expected
        };
        assert_eq!(
            check(&[expected, extra], identity, identity, None),
            Err(RouteNotVerified(DmarError::NoRemappingUnit)),
        );
        table[69] = 0x1f;
        finalize_table(&mut table);
        let outside = DmarTopology::<1, 1>::parse(&table).unwrap();
        let mut source = Census { ids: [identity, absent], reads: 0, replacement: None };
        assert_eq!(
            outside.check_boot_pci_requesters(&mcfg, arena, &[expected], &mut source, false),
            Err(RouteNotVerified(DmarError::ConfigReadFailed)),
        );
    }

    #[test]
    fn boot_pcie_observation_requires_complete_census_and_endpoint_samples() {
        use BootVtdInventoryError::*;
        struct Census {
            address: DeviceAddress,
            commands: [Option<u32>; 2],
            command_reads: usize,
            absent_identity: Option<u32>,
            capability_header: u32,
            device_status: Option<u32>,
            status_reads: usize,
        }
        impl PciConfigSpace for Census {
            fn read_u32(&mut self, address: DeviceAddress, offset: u16) -> Option<u32> {
                if address != self.address {
                    assert_eq!(offset, 0);
                    return self.absent_identity;
                }
                match offset {
                    0 => Some(0x1234_8086),
                    4 => {
                        let index = self.command_reads;
                        self.command_reads += 1;
                        self.commands.get(index).copied().unwrap_or(Some(1 << 20))
                    }
                    0x0c => Some(0),
                    0x34 => Some(0x40),
                    0x40 => Some(self.capability_header),
                    0x48 => {
                        self.status_reads += 1;
                        self.device_status
                    }
                    _ => panic!("unexpected configuration access"),
                }
            }
        }
        let mut table = dmar();
        table[52] = 0;
        table[64..72].copy_from_slice(&[1, 8, 0, 0, 0, 0x20, 3, 7]);
        finalize_table(&mut table);
        let dmar = DmarTopology::<1, 1>::parse(&table).unwrap();
        let mcfg = McfgTopology::<1>::parse(&mcfg()).unwrap();
        let arena = host_arena(0x20_0000, 256);
        let address = DeviceAddress::new(0, 0x20, 3, 7).unwrap();
        let expected = [BootPciRequester {
            address,
            vendor_device: 0x1234_8086,
            remapper: PhysAddr::new(0xfed9_0000).unwrap(),
        }];
        let policy = PinnedBootPciPolicy::bind(
            PinnedBootPciPolicy::digest(&mcfg, &expected).unwrap(), &mcfg, &expected,
        ).unwrap();
        for (commands, result, reads) in [
            ([Some(0), Some(0x0010_0002)], Ok(()), 2),
            ([Some(4), Some(0)], Err(BusMasterEnabled(address)), 1),
            ([Some(0), Some(4)], Err(BusMasterEnabled(address)), 2),
            ([Some(0), None], Err(ConfigUnavailable), 2),
            ([Some(u32::MAX), Some(0)], Err(ConfigUnavailable), 1),
        ] {
            let mut config = Census {
                address,
                commands,
                command_reads: 0,
                absent_identity: Some(u32::MAX),
                capability_header: 0x0002_0010,
                device_status: Some(0),
                status_reads: 0,
            };
            assert_eq!(dmar.check_pinned_boot_pci_bus_master_off(&policy, arena, &mut config), result);
            assert_eq!(config.command_reads, reads);
            assert_eq!(config.status_reads, 0);
        }

        // All configuration and routing inputs here are synthetic. A missing
        // config read never substitutes for the all-ones absent identity.
        let observed = BootPciePendingObservation {
            requester: expected[0],
            requester_count: 1,
            capability_offset: 0x40,
        };
        for (absent_identity, command, header, status, verdict, status_reads) in [
            (Some(u32::MAX), 0, 0x0002_0010, Some(0), Ok(observed), 2),
            (None, 0, 0x0002_0010, Some(0), Err(ConfigUnavailable), 0),
            (Some(u32::MAX), 4, 0x0002_0010, Some(0), Err(BusMasterEnabled(address)), 0),
            (Some(u32::MAX), 0, 0x0092_0010, Some(0), Err(PciePendingStatusUnverified(address)), 0),
            (Some(u32::MAX), 0, 0x0002_0010, None, Err(ConfigUnavailable), 1),
            (Some(u32::MAX), 0, 0x0002_0010, Some(1 << 21), Err(PcieTransactionsPending(address)), 1),
        ] {
            let mut config = Census {
                address,
                commands: [Some(command); 2],
                command_reads: 0,
                absent_identity,
                capability_header: header,
                device_status: status,
                status_reads: 0,
            };
            assert_eq!(
                dmar.check_selected_boot_pcie_pending_clear(&policy, arena, address, &mut config),
                verdict
            );
            assert_eq!(config.status_reads, status_reads);
        }
    }

    #[test]
    fn pcie_pending_check_rejects_malformed_caps_pending_and_command_changes() {
        use BootVtdInventoryError::*;
        struct Config {
            ptr: u32,
            header: u32,
            next: u32,
            values: [Option<u32>; 2],
            reads: usize,
            status_reads: usize,
            enable_after_status: bool,
        }
        impl PciConfigSpace for Config {
            fn read_u32(&mut self, _address: DeviceAddress, offset: u16) -> Option<u32> {
                match offset {
                    0 => Some(0x1234_8086),
                    4 => {
                        self.reads += 1;
                        Some((1 << 20) | if self.enable_after_status && self.reads == 2 { 4 } else { 0 })
                    }
                    0x0c => Some(0),
                    0x34 => Some(self.ptr),
                    0x40 => Some(self.header),
                    0x44 => Some(self.next),
                    0x48 => {
                        let value = self.values[self.status_reads];
                        self.status_reads += 1;
                        value
                    }
                    0xf8 => Some(0x0002_0010),
                    _ => panic!("unexpected offset"),
                }
            }
        }
        let address = DeviceAddress::new(0, 0x20, 3, 7).unwrap();
        let requester = BootPciRequester {
            address, vendor_device: 0x1234_8086, remapper: PhysAddr::new(0xfed9_0000).unwrap(),
        };
        let unverified = Err(PciePendingStatusUnverified(address));
        for (ptr, header, next, values, enable, verdict, samples) in [
            (0x40, 0x0002_0010, 0, [Some(0), Some(0)], false, Ok(()), 2),
            (0x40, 0x0002_0010, 0, [Some(0), Some(1 << 21)], false, Err(PcieTransactionsPending(address)), 2),
            (0x40, 0x0002_0010, 0, [Some(0), None], false, Err(ConfigUnavailable), 2),
            (0x40, 0x0002_0010, 0, [Some(0), Some(0)], true, Err(BusMasterEnabled(address)), 1),
            (0x41, 0, 0, [None; 2], false, unverified, 0),
            (0x40, 0x0002_4010, 0, [None; 2], false, unverified, 0),
            (0x40, 0x0002_4410, 0x0002_0010, [None; 2], false, unverified, 0),
            (0x40, 0x0002_4410, 0x0000_0001, [None; 2], false, unverified, 0),
            (0x40, 0x0042_0010, 0, [None; 2], false, unverified, 0),
            (0x40, 0x0000_0001, 0, [None; 2], false, unverified, 0),
            (0xf8, 0, 0, [None; 2], false, unverified, 0),
        ] {
            let mut config = Config { ptr, header, next, values, reads: 0, status_reads: 0, enable_after_status: enable };
            assert_eq!(check_selected_pcie_device_status(requester, &mut config).map(|_| ()), verdict);
            assert_eq!(config.status_reads, samples);
        }
    }

    #[test]
    fn boot_inventory_keeps_scoped_and_fallback_units_and_checks_segment_coverage() {
        use BootVtdInventoryError::*;
        let arena = host_arena(0x20_0000, 256);
        let mcfg = McfgTopology::<1>::parse(&mcfg()).unwrap();
        let mut table = routing_dmar();
        let topology = DmarTopology::<2, 2>::parse(&table).unwrap();
        let candidate = topology.boot_vtd_inventory(&mcfg, arena).unwrap();
        assert_eq!(candidate.arena(), arena);
        assert!(candidate.units().map(|unit| unit.register_base.get()).eq([0xfed9_0000, 0xfeda_0000]));
        table[78] = 0;
        finalize_table(&mut table);
        let topology = DmarTopology::<2, 2>::parse(&table).unwrap();
        assert_eq!(topology.boot_vtd_inventory(&mcfg, arena).unwrap_err(), UncoveredSegment);
        table[80] = 1;
        finalize_table(&mut table);
        let topology = DmarTopology::<2, 2>::parse(&table).unwrap();
        assert_eq!(topology.boot_vtd_inventory(&mcfg, arena).unwrap_err(), SegmentMismatch);
    }

    #[test]
    fn qemu_native_dmar_scopes_do_not_cover_the_advertised_segment() {
        // Checksummed XSDT-selected tables from an enrolled QEMU 11.1.3
        // q35 boot, byte-identical to the strict v3 handoff's copies.
        let dmar = [
            0x44, 0x4d, 0x41, 0x52, 0x78, 0, 0, 0, 1, 4, 0x42, 0x4f, 0x43, 0x48, 0x53, 0x20,
            0x42, 0x58, 0x50, 0x43, 0x20, 0x20, 0x20, 0x20, 1, 0, 0, 0, 0x42, 0x58, 0x50, 0x43,
            1, 0, 0, 0, 0x2f, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
            0, 0, 0x48, 0, 0, 0, 0, 0, 0, 0, 0xd9, 0xfe, 0, 0, 0, 0,
            3, 8, 0, 0, 0, 0xff, 0, 0, 1, 8, 0, 0, 0, 0, 0, 0,
            1, 8, 0, 0, 0, 0, 1, 0, 1, 8, 0, 0, 0, 0, 2, 0,
            1, 8, 0, 0, 0, 0, 0x1f, 0, 1, 8, 0, 0, 0, 0, 0x1f, 2,
            1, 8, 0, 0, 0, 0, 0x1f, 3,
        ];
        let mcfg = [
            0x4d, 0x43, 0x46, 0x47, 0x3c, 0, 0, 0, 1, 0x5c, 0x42, 0x4f, 0x43, 0x48, 0x53, 0x20,
            0x42, 0x58, 0x50, 0x43, 0x20, 0x20, 0x20, 0x20, 1, 0, 0, 0, 0x42, 0x58, 0x50, 0x43,
            1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xe0,
            0, 0, 0, 0, 0, 0, 0, 0xff, 0, 0, 0, 0,
        ];
        let dmar = DmarTopology::<8, 32>::parse(&dmar).unwrap();
        let mcfg = McfgTopology::<16>::parse(&mcfg).unwrap();
        let arena = host_arena(0x19ad_8000, 256);
        let unit = dmar.units().next().unwrap();
        assert!(!unit.include_all);
        assert_eq!(dmar.scopes(unit).count(), 7);
        assert_eq!(
            dmar.boot_vtd_inventory(&mcfg, arena).unwrap_err(),
            BootVtdInventoryError::UncoveredSegment,
        );
    }

    #[test]
    fn boot_inventory_rejects_unhandled_dmar_metadata_and_non_ram_apertures() {
        use BootVtdInventoryError::*;
        let mcfg = McfgTopology::<1>::parse(&mcfg()).unwrap();
        let topology = DmarTopology::<1, 1>::parse(&dmar()).unwrap();
        for base in [0xfed9_0000, 0xe200_0000] {
            assert_eq!(
                topology.boot_vtd_inventory(&mcfg, host_arena(base, 1)).unwrap_err(),
                ArenaOverlap,
            );
        }
        assert_eq!(
            topology.boot_vtd_inventory(&mcfg, host_arena(1 << 47, 1)).unwrap_err(),
            InvalidArena,
        );
        let mut table = [0u8; 80];
        table[..72].copy_from_slice(&dmar());
        table[4..8].copy_from_slice(&80u32.to_le_bytes());
        table[72..76].copy_from_slice(&[5, 0, 8, 0]);
        finalize_table(&mut table);
        let topology = DmarTopology::<1, 1>::parse(&table).unwrap();
        assert_eq!(
            topology.boot_vtd_inventory(&mcfg, host_arena(0x20_0000, 1)).unwrap_err(),
            UnsupportedTopology,
        );
    }

    #[test]
    fn fixed_remapper_observation_is_bounded_stable_and_read_width_aware() {
        use VtdBootObservationError::*;
        use VtdBootRegister::*;

        let order = [Capability, ExtendedCapability, GlobalStatus, RootTableAddress];
        assert_eq!(order.map(VtdBootRegister::location), [(8, 8), (16, 8), (28, 4), (32, 8)]);
        // The derived aperture extends past the mapped first page. The
        // sampler must never try to read a dynamic offset from that range.
        let values = [0x300 << 24, 0x200 << 8, 0, 0];
        let run = |override_read: Option<(usize, Option<u64>)>| {
            let mut reads = 0;
            let result = sample_boot_vtd_fixed(|register| {
                assert!(reads < 8);
                assert_eq!(register, order[reads % 4]);
                let value = override_read.filter(|&(index, _)| index == reads)
                    .map_or(Some(values[reads % 4]), |(_, value)| value);
                reads += 1;
                value
            });
            (result, reads)
        };
        let (ok, reads) = run(None);
        assert_eq!(reads, 8);
        let observation = ok.unwrap();
        assert_eq!(observation.global_status, 0);
        assert_eq!(observation.root_table_address, 0);
        assert!(observation.advertised_layout.bytes() > PAGE_SIZE);
        for (index, value) in values.into_iter().enumerate() {
            assert_eq!(run(Some((4 + index, Some(value ^ 1)))), (Err(Unstable), 8));
        }
        assert_eq!(run(Some((5, None))), (Err(Unavailable), 6));
        assert_eq!(run(Some((0, Some(u64::MAX)))), (Err(Unavailable), 1));
        assert_eq!(run(Some((2, Some(1 << 32)))), (Err(Unavailable), 3));
        assert_eq!(run(Some((2, Some(u32::MAX.into())))), (Err(Unavailable), 3));
        assert_eq!(
            sample_boot_vtd_fixed(|_| Some(0)),
            Err(InvalidLayout(VtdError::InvalidRegisterLayout)),
        );
    }

    #[test]
    fn boot_remapper_read_plan_requires_exact_independently_classified_pages() {
        use crate::{MemoryMap, arch::x86_64::{BootVtdReadPlan, PagePermissions, PlatformMmioError, VirtAddr}};

        let mcfg = McfgTopology::<1>::parse(&mcfg()).unwrap();
        let dmar = DmarTopology::<2, 2>::parse(&routing_dmar()).unwrap();
        let inventory = dmar.boot_vtd_inventory(&mcfg, host_arena(0x20_0000, 1)).unwrap();
        let mmio = |start, kind| MemoryRegion::new(PhysAddr::new(start).unwrap(), 1, kind).unwrap();
        let first = mmio(0xfed9_0000, MemoryKind::Mmio);
        let second = mmio(0xfeda_0000, MemoryKind::Mmio);
        let regions = [first, second];
        let memory = MemoryMap::new(&regions).unwrap();
        let start = VirtAddr::new(0xffff_9000_0000_0000).unwrap();
        let plan = BootVtdReadPlan::<2>::new(&inventory, &memory, start).unwrap();
        assert!(plan.mappings().enumerate().all(|(i, (segment, entry))| {
            segment == 0 && entry.physical_start() == regions[i].start()
                && entry.virtual_start().get() == start.get() + i as u64 * PAGE_SIZE
                && entry.pages() == 1 && entry.permissions() == PagePermissions::KERNEL_MMIO_READ
        }));
        assert_eq!(plan.mappings().count(), 2);
        use crate::arch::x86_64::BootEcamReservationError::{OutsideHostTables, Overlap};
        let same_table = BootVtdReadPlan::<2>::new(&inventory, &memory, start).unwrap();
        let crossing_2m = VirtAddr::new(0xffff_9000_001f_f000).unwrap();
        let crossing_1g = VirtAddr::new(0xffff_9000_3fff_f000).unwrap();
        assert_eq!(same_table.required_table_frames(), 3);
        assert_eq!(BootVtdReadPlan::<2>::new(&inventory, &memory, crossing_2m).unwrap().required_table_frames(), 4);
        let crossing = BootVtdReadPlan::<2>::new(&inventory, &memory, crossing_1g).unwrap();
        assert_eq!(crossing.required_table_frames(), 5);
        let host = [host_arena(0x20_0000, 8), first, second];
        let host_map = MemoryMap::new(&host).unwrap();
        let supervisor = host_arena(0x20_0000, 2);
        let ecam = host_arena(0x20_2000, 1);
        let base = PhysAddr::new(0x20_3000).unwrap();
        assert_eq!(crossing.check_table_reservation(&host_map, base, supervisor, ecam),
            Ok(host_arena(base.get(), 5)));
        assert_eq!(crossing.check_table_reservation(&host_map, ecam.start(), supervisor, ecam),
            Err(Overlap));
        assert_eq!(crossing.check_table_reservation(&host_map, base, supervisor, supervisor),
            Err(Overlap));
        assert_eq!(crossing.check_table_reservation(&host_map, PhysAddr::new(0x20_4000).unwrap(), supervisor, ecam),
            Err(OutsideHostTables));
        // Sample every exact unit, rather than allowing one stable unit
        // to stand in for the complete inventory.
        use super::{VtdBootRegister, VtdBootObservationError};
        let mut reads = [0; 2];
        let mut sample = |fail_second: bool| {
            plan.observe_fixed(|segment, mapping, register| {
                assert_eq!(segment, 0);
                let i = usize::from(mapping.physical_start() == second.start());
                assert_eq!(mapping.physical_start(), regions[i].start());
                assert_eq!(mapping.virtual_start().get(), start.get() + i as u64 * PAGE_SIZE);
                reads[i] += 1;
                if fail_second && i == 1 {
                    return None;
                }
                Some(match register {
                    VtdBootRegister::Capability => 0x40 << 24,
                    VtdBootRegister::ExtendedCapability => 0x20 << 8,
                    VtdBootRegister::GlobalStatus => 0,
                    VtdBootRegister::RootTableAddress => i as u64 * PAGE_SIZE,
                })
            })
        };
        let observations = sample(false).unwrap();
        assert_eq!(observations.for_unit(0, first.start()).unwrap().root_table_address, 0);
        assert_eq!(observations.for_unit(0, second.start()).unwrap().root_table_address, PAGE_SIZE);
        assert_eq!(observations.for_unit(1, first.start()), None);
        let arena = host_arena(0x20_0000, 1);
        assert_eq!(
            dmar.check_observed_boot_vtd_register_ranges(&mcfg, arena, &memory, &observations),
            Ok([Some(first), Some(second)]),
        );
        let single = DmarTopology::<1, 1>::parse(&super::tests::dmar()).unwrap();
        assert_eq!(
            single.check_observed_boot_vtd_register_ranges(&mcfg, arena, &memory, &observations),
            Err(BootVtdInventoryError::RegisterExtentUnavailable),
        );
        let mut other = routing_dmar();
        other[82..90].copy_from_slice(&0xfeda_1000u64.to_le_bytes());
        finalize_table(&mut other);
        let other = DmarTopology::<2, 2>::parse(&other).unwrap();
        assert_eq!(
            other.check_observed_boot_vtd_register_ranges(&mcfg, arena, &memory, &observations),
            Err(BootVtdInventoryError::RegisterExtentUnavailable),
        );
        assert_eq!(
            sample(true),
            Err((0, second.start(), VtdBootObservationError::Unavailable)),
        );
        assert_eq!(reads, [16, 9]);
        assert_eq!(BootVtdReadPlan::<1>::new(&inventory, &memory, start).unwrap_err(), PlatformMmioError::ManifestFull);
        for regions in [
            [first, mmio(0xfeda_0000, MemoryKind::Reserved)],
            [first, mmio(0xfeda_1000, MemoryKind::Mmio)],
            [mmio(0xfed9_0000, MemoryKind::Free), second],
        ] {
            let memory = MemoryMap::new(&regions).unwrap();
            assert_eq!(BootVtdReadPlan::<2>::new(&inventory, &memory, start).unwrap_err(), PlatformMmioError::OutsideFirmwareMmio);
        }
        for address in [0x8000_0000, 0xffff_907f_ffff_f000] {
            let start = VirtAddr::new(address).unwrap();
            assert_eq!(BootVtdReadPlan::<2>::new(&inventory, &memory, start).unwrap_err(), PlatformMmioError::InvalidRange);
        }
    }

    #[test]
    fn boot_register_extension_checks_every_page_and_rejects_conflicts() {
        use BootVtdInventoryError::*;

        let mcfg = McfgTopology::<1>::parse(&mcfg()).unwrap();
        let arena = host_arena(0x20_0000, 1);
        let mut table = routing_dmar();
        // Make the units adjacent after the first unit's two-page extent.
        table[82..90].copy_from_slice(&0xfed9_2000u64.to_le_bytes());
        finalize_table(&mut table);
        let dmar = DmarTopology::<2, 2>::parse(&table).unwrap();
        let small = VtdRegisterLayout::from_capabilities(0x40 << 24, 0x20 << 8).unwrap();
        let two = VtdRegisterLayout::from_capabilities(0x100 << 24, 0x20 << 8).unwrap();
        let three = VtdRegisterLayout::from_capabilities(0x200 << 24, 0x20 << 8).unwrap();
        let region = |base, pages, kind| MemoryRegion::new(PhysAddr::new(base).unwrap(), pages, kind).unwrap();
        let regions = [region(0xfed9_0000, 3, MemoryKind::Mmio)];
        let check = |topology: &DmarTopology<2, 2>, regions: &[MemoryRegion], first, second| {
            let map = MemoryMap::new(regions).unwrap();
            topology.check_boot_vtd_register_ranges(&mcfg, arena, &map, |segment, base| {
                assert_eq!(segment, 0);
                if base == topology.units().next().unwrap().register_base { first } else { second }
            })
        };
        assert_eq!(check(&dmar, &regions, Some(two), Some(small)).unwrap(), [
            Some(region(0xfed9_0000, 2, MemoryKind::Mmio)),
            Some(region(0xfed9_2000, 1, MemoryKind::Mmio)),
        ]);
        assert_eq!(check(&dmar, &regions, Some(two), None), Err(RegisterExtentUnavailable));
        assert_eq!(check(&dmar, &regions, Some(three), Some(small)), Err(ApertureOverlap));
        let split = [
            region(0xfed9_0000, 1, MemoryKind::Mmio),
            region(0xfed9_1000, 1, MemoryKind::Reserved),
            region(0xfed9_2000, 1, MemoryKind::Mmio),
        ];
        assert_eq!(check(&dmar, &split, Some(two), Some(small)), Err(RegisterExtentNotMmio));
        table[56..64].copy_from_slice(&0xe1ff_f000u64.to_le_bytes());
        finalize_table(&mut table);
        let dmar = DmarTopology::<2, 2>::parse(&table).unwrap();
        assert_eq!(check(&dmar, &regions, Some(two), Some(small)), Err(ApertureOverlap));
        table[56..64].copy_from_slice(&0x1f_f000u64.to_le_bytes());
        finalize_table(&mut table);
        let dmar = DmarTopology::<2, 2>::parse(&table).unwrap();
        assert_eq!(check(&dmar, &regions, Some(two), Some(small)), Err(ArenaOverlap));
    }

    #[test]
    fn boot_inventory_rejects_conflicting_apertures_outside_the_host_arena() {
        use BootVtdInventoryError::ApertureOverlap;

        let arena = host_arena(0x20_0000, 1);
        let mcfg = McfgTopology::<1>::parse(&mcfg()).unwrap();
        let mut table = [0u8; 104];
        table[..72].copy_from_slice(&dmar());
        table[4..8].copy_from_slice(&104u32.to_le_bytes());
        table[72..76].copy_from_slice(&[1, 0, 32, 0]);
        table[96..].copy_from_slice(&[1, 8, 0, 0, 0, 2, 4, 0]);
        let mut check = |register: u64, reserved: u64, pages: u64| {
            table[56..64].copy_from_slice(&register.to_le_bytes());
            table[80..88].copy_from_slice(&reserved.to_le_bytes());
            table[88..96].copy_from_slice(&(reserved + pages * PAGE_SIZE - 1).to_le_bytes());
            finalize_table(&mut table);
            let topology = DmarTopology::<1, 2>::parse(&table).unwrap();
            topology.boot_vtd_inventory(&mcfg, arena).map(|_| ())
        };

        // A nonzero start bus makes the actual ECAM range e200_0000..e300_0000.
        assert_eq!(check(0xe1ff_f000, 0xe300_0000, 1), Ok(()));
        assert_eq!(check(0xe300_0000, 0xe1ff_f000, 1), Ok(()));
        assert_eq!(check(0xe200_0000, 0x30_0000, 1), Err(ApertureOverlap));
        assert_eq!(check(0xe2ff_f000, 0x30_0000, 1), Err(ApertureOverlap));
        assert_eq!(check(0xfed9_0000, 0xe1ff_f000, 2), Err(ApertureOverlap));
        assert_eq!(check(0xfed9_0000, 0xe2ff_f000, 1), Err(ApertureOverlap));
        assert_eq!(check(0xfed9_0000, 0xfed8_f000, 2), Err(ApertureOverlap));
        assert_eq!(check(0xfed9_0000, 0xfed8_f000, 1), Ok(()));
    }

    #[test]
    fn boot_inventory_rejects_any_reserved_region_intersecting_the_arena() {
        let mcfg = McfgTopology::<1>::parse(&mcfg()).unwrap();
        let mut table = [0u8; 104];
        table[..72].copy_from_slice(&dmar());
        table[4..8].copy_from_slice(&104u32.to_le_bytes());
        table[72..76].copy_from_slice(&[1, 0, 32, 0]);
        table[80..88].copy_from_slice(&0x20_1000u64.to_le_bytes());
        table[88..96].copy_from_slice(&0x20_1fffu64.to_le_bytes());
        table[96..].copy_from_slice(&[1, 8, 0, 0, 0, 2, 4, 0]);
        finalize_table(&mut table);
        let topology = DmarTopology::<1, 2>::parse(&table).unwrap();
        assert!(topology.boot_vtd_inventory(&mcfg, host_arena(0x20_0000, 1)).is_ok());
        assert_eq!(
            topology.boot_vtd_inventory(&mcfg, host_arena(0x20_0000, 2)).unwrap_err(),
            BootVtdInventoryError::ArenaOverlap,
        );
    }

    struct Config {
        bridge_header: u32,
    }

    impl PciConfigSpace for Config {
        fn read_u32(&mut self, address: DeviceAddress, offset: u16) -> Option<u32> {
            let bridge = DeviceAddress::new(0, 2, 3, 0).unwrap();
            let endpoint = DeviceAddress::new(0, 5, 1, 0).unwrap();
            let fallback = DeviceAddress::new(0, 7, 2, 0).unwrap();
            match (address, offset) {
                (address, 0) if address == bridge || address == endpoint || address == fallback => {
                    Some(0x1234_8086)
                }
                (address, 0x0c) if address == bridge => Some(self.bridge_header),
                (address, 0x18) if address == bridge => Some(2 | (5 << 8) | (5 << 16)),
                _ => None,
            }
        }
    }

    #[test]
    fn parses_checked_drhd_and_complete_pci_path() {
        let topology = DmarTopology::<2, 4>::parse(&dmar()).unwrap();
        assert_eq!(topology.host_address_width, 48);
        let unit = topology.units().next().unwrap();
        assert!(unit.include_all);
        assert_eq!(unit.register_base.get(), 0xfed9_0000);
        let scope = topology.scopes(unit).next().unwrap();
        assert_eq!(scope.start_bus, 2);
        assert_eq!(scope.path_len, 1);
        assert_eq!(
            scope.path[0],
            PciPathElement {
                device: 3,
                function: 0
            }
        );
    }

    #[test]
    fn ecam_bus_master_write_preserves_status_and_other_functions() {
        #[repr(align(4096))]
        struct Window([u8; 1 << 20]);
        let mut memory = Window([0; 1 << 20]);
        let function = (3 << 15) | (1 << 12);
        memory.0[function..function + 4].copy_from_slice(&0x1234_8086u32.to_le_bytes());
        memory.0[function + 4..function + 8].copy_from_slice(&0xabcd_0402u32.to_le_bytes());
        let addr = DeviceAddress::new(7, 42, 3, 1).unwrap();
        let absent = DeviceAddress::new(7, 42, 3, 0).unwrap();
        let outside = DeviceAddress::new(7, 43, 3, 1).unwrap();
        // SAFETY: this aligned, uniquely owned buffer stands in for one bus
        // of writable ECAM; the test retains it throughout all access.
        unsafe {
            let mut ecam =
                NativeEcamSegment::new(memory.0.as_mut_ptr(), memory.0.len(), 7, 42, 42).unwrap();
            assert_eq!(
                ecam.set_bus_master(absent, 0, true),
                Err(EcamCommandError::Absent)
            );
            assert_eq!(
                ecam.set_bus_master(outside, 0, true),
                Err(EcamCommandError::OutsideWindow)
            );
            assert_eq!(
                ecam.set_bus_master(addr, 2, true),
                Err(EcamCommandError::CommandChanged)
            );
            assert_eq!(ecam.read_u32(addr, 4), Some(0xabcd_0402));
            ecam.set_bus_master(addr, 0x402, true).unwrap();
            assert_eq!(ecam.read_u32(addr, 4), Some(0xabcd_0406));
            ecam.set_bus_master(addr, 0x406, false).unwrap();
            assert_eq!(ecam.read_u32(addr, 4), Some(0xabcd_0402));
            assert_eq!(ecam.read_u32(absent, 4), Some(0));
        }
    }

    #[test]
    fn parses_bounded_mcfg_allocations() {
        let topology = McfgTopology::<2>::parse(&mcfg()).unwrap();
        let allocation = topology.allocations().next().unwrap();
        assert_eq!(allocation.base.get(), 0xe000_0000);
        assert_eq!(allocation.segment, 0);
        assert_eq!(allocation.start_bus, 0x20);
        assert_eq!(allocation.end_bus, 0x2f);
        assert_eq!(allocation.bytes(), 16 << 20);
        assert_eq!(allocation.physical_start(), 0xe200_0000);
    }

    #[test]
    fn capability_layout_bounds_all_register_arrays() {
        assert_eq!(
            VtdRegisterLayout::from_capabilities(0x40 << 24, 0),
            Err(VtdError::InvalidRegisterLayout)
        );
        assert_eq!(
            VtdRegisterLayout::from_capabilities(0, 0x20 << 8),
            Err(VtdError::InvalidFaultLayout)
        );
        let maximum =
            VtdRegisterLayout::from_capabilities((0x3ff << 24) | (0xff << 40), 0x3fe << 8).unwrap();
        assert_eq!(maximum.pages(), 5);
        assert_eq!(maximum.bytes(), 5 * PAGE_SIZE);
    }

    #[test]
    fn register_layout_rejects_offsets_aliasing_fixed_or_dynamic_registers() {
        for (cap, ecap, expected) in [
            (0x40 << 24, 3 << 8, VtdError::InvalidRegisterLayout),
            (3 << 24, 0x20 << 8, VtdError::InvalidFaultLayout),
            (
                (0x21 << 24) | (1 << 40),
                0x22 << 8,
                VtdError::InvalidRegisterLayout,
            ),
        ] {
            assert_eq!(
                VtdRegisterLayout::from_capabilities(cap, ecap),
                Err(expected)
            );
        }
    }

    #[test]
    fn exact_register_aperture_cannot_be_extended_by_page_padding() {
        for (cap, ecap) in [(0x22 << 24, 0x0f << 8), (0x0f << 24, 0x22 << 8)] {
            let layout = VtdRegisterLayout::from_capabilities(cap, ecap).unwrap();
            assert_eq!(layout.pages(), 1);
            assert_eq!(layout.require_aperture(0x230), Ok(()));
            assert_eq!(
                layout.require_aperture(0x22f),
                Err(VtdError::InsufficientRegisterAperture)
            );
        }
        let mut registers = Registers::new(false);
        registers.values[CAP_OFFSET / 8] = (0x40 << 24) | (1 << 40);
        assert!(matches!(
            VtdInvalidator::new(registers, 4),
            Err(VtdError::InsufficientRegisterAperture)
        ));
    }

    #[test]
    fn active_root_requires_translation_and_completed_pointer() {
        let mut disabled = VtdInvalidator::new(Registers::new(false), 4).unwrap();
        assert_eq!(
            disabled.active_legacy_root(),
            Err(VtdError::TranslationDisabled)
        );

        let mut registers = Registers::new(false);
        registers.values[GSTS_OFFSET / 8] = u64::from(GSTS_TRANSLATION_ENABLED);
        let mut inactive = VtdInvalidator::new(registers, 4).unwrap();
        assert_eq!(
            inactive.active_legacy_root(),
            Err(VtdError::RootPointerInactive)
        );

        let mut registers = Registers::new(false);
        registers.values[GSTS_OFFSET / 8] =
            u64::from(GSTS_TRANSLATION_ENABLED | GSTS_ROOT_POINTER_ACTIVE);
        registers.values[RTADDR_OFFSET / 8] = 0x10_0000;
        let mut active = VtdInvalidator::new(registers, 4).unwrap();
        assert_eq!(active.active_legacy_root(), Ok(0x10_0000));
    }

    #[test]
    fn rejects_corrupt_and_overlapping_mcfg_allocations() {
        let mut corrupt = mcfg();
        corrupt[44] ^= 1;
        assert_eq!(
            McfgTopology::<2>::parse(&corrupt),
            Err(McfgError::BadChecksum)
        );

        let original = mcfg();
        let mut overlap = [0u8; 76];
        overlap[..60].copy_from_slice(&original);
        overlap[4..8].copy_from_slice(&76u32.to_le_bytes());
        overlap[60..68].copy_from_slice(&0xf000_0000u64.to_le_bytes());
        overlap[68..70].copy_from_slice(&0u16.to_le_bytes());
        overlap[70] = 0x2f;
        overlap[71] = 0x30;
        finalize_table(&mut overlap);
        assert_eq!(
            McfgTopology::<2>::parse(&overlap),
            Err(McfgError::DuplicateOrOverlapping)
        );
    }

    #[test]
    fn rejects_corruption_truncation_and_ambiguous_units() {
        let mut corrupt = dmar();
        corrupt[56] ^= 1;
        assert_eq!(
            DmarTopology::<2, 4>::parse(&corrupt),
            Err(DmarError::BadChecksum)
        );
        let mut truncated = dmar();
        truncated[50..52].copy_from_slice(&25u16.to_le_bytes());
        finalize_table(&mut truncated);
        assert_eq!(
            DmarTopology::<2, 4>::parse(&truncated),
            Err(DmarError::Truncated)
        );

        let original = dmar();
        let mut duplicate = [0u8; 96];
        duplicate[..72].copy_from_slice(&original);
        duplicate[4..8].copy_from_slice(&96u32.to_le_bytes());
        duplicate[72..96].copy_from_slice(&original[48..72]);
        finalize_table(&mut duplicate);
        assert_eq!(
            DmarTopology::<2, 4>::parse(&duplicate),
            Err(DmarError::AmbiguousUnit)
        );
    }

    #[test]
    fn rmrr_gates_only_covered_requester_routes_without_adding_identity_maps() {
        let endpoint = DeviceAddress::new(0, 5, 1, 0).unwrap();
        let fallback = DeviceAddress::new(0, 7, 2, 0).unwrap();
        for (kind, bus, device) in [(1, 5, 1), (2, 2, 3)] {
            let mut table = [0u8; 122];
            table[..90].copy_from_slice(&routing_dmar());
            table[4..8].copy_from_slice(&122u32.to_le_bytes());
            table[90..94].copy_from_slice(&[1, 0, 32, 0]);
            table[98..106].copy_from_slice(&0x7000u64.to_le_bytes());
            table[106..114].copy_from_slice(&0x8fffu64.to_le_bytes());
            table[114..].copy_from_slice(&[kind, 8, 0, 0, 0, bus, device, 0]);
            finalize_table(&mut table);
            let topology = DmarTopology::<2, 2>::parse(&table).unwrap();
            let region = topology.reserved_regions().next().unwrap();
            assert_eq!(
                (region.segment, region.base.get(), region.end_exclusive),
                (0, 0x7000, 0x9000)
            );
            let mut config = Config {
                bridge_header: 1 << 16,
            };
            assert!(topology.unit_for_requester(endpoint, &mut config).is_ok());
            assert_eq!(
                topology.route_for_requester(endpoint, &mut config),
                Err(DmarError::RequesterNeedsReservedMemory)
            );
            assert!(topology.route_for_requester(fallback, &mut config).is_ok());
            assert_eq!(
                DmarTopology::<2, 1>::parse(&table),
                Err(DmarError::ScopeTableFull)
            );

            table[106..114].copy_from_slice(&0x9000u64.to_le_bytes());
            finalize_table(&mut table);
            assert_eq!(
                DmarTopology::<2, 2>::parse(&table),
                Err(DmarError::InvalidReservedRegion)
            );
        }
    }

    #[test]
    fn resolves_bridge_paths_and_prefers_explicit_unit() {
        let topology = DmarTopology::<2, 2>::parse(&routing_dmar()).unwrap();
        let mut config = Config {
            bridge_header: 1 << 16,
        };
        let endpoint = DeviceAddress::new(0, 5, 1, 0).unwrap();
        assert_eq!(
            topology
                .unit_for_requester(endpoint, &mut config)
                .unwrap()
                .register_base
                .get(),
            0xfed9_0000
        );
        let route = topology.route_for_requester(endpoint, &mut config).unwrap();
        assert_eq!(route.requester(), endpoint);
        assert_eq!(route.register_base().get(), 0xfed9_0000);
        let fallback = DeviceAddress::new(0, 7, 2, 0).unwrap();
        assert_eq!(
            topology
                .unit_for_requester(fallback, &mut config)
                .unwrap()
                .register_base
                .get(),
            0xfeda_0000
        );
    }

    struct BridgeWindows {
        subordinate: u8,
    }

    impl PciConfigSpace for BridgeWindows {
        fn read_u32(&mut self, address: DeviceAddress, offset: u16) -> Option<u32> {
            let bridge = (address.bus(), address.device());
            match (bridge, offset) {
                ((2, 3) | (5, 1) | (8, 14) | (9, 1), 0) => Some(0x1234_8086),
                ((2, 3) | (5, 1), 0x0c) => Some(1 << 16),
                ((2, 3), 0x18) => Some(u32::from_le_bytes([2, 5, 9, 0])),
                ((5, 1), 0x18) => Some(u32::from_le_bytes([5, 6, self.subordinate, 0])),
                _ => None,
            }
        }
    }

    #[test]
    fn downstream_xhci_requester_uses_the_explicit_bridge_unit() {
        let mut table = routing_dmar();
        table[64] = 2;
        finalize_table(&mut table);
        let topology = DmarTopology::<2, 2>::parse(&table).unwrap();
        let mut config = BridgeWindows { subordinate: 8 };
        let endpoint = DeviceAddress::new(0, 8, 14, 0).unwrap();
        let bridge = DeviceAddress::new(0, 5, 1, 0).unwrap();
        let outside = DeviceAddress::new(0, 9, 1, 0).unwrap();
        for address in [endpoint, bridge] {
            let route = topology.route_for_requester(address, &mut config).unwrap();
            assert_eq!(route.requester(), address);
            assert_eq!(route.register_base().get(), 0xfed9_0000);
        }
        assert_eq!(
            topology
                .route_for_requester(outside, &mut config)
                .unwrap()
                .register_base()
                .get(),
            0xfeda_0000
        );
        for invalid_limit in [5, 10] {
            config.subordinate = invalid_limit;
            assert_eq!(
                topology.route_for_requester(endpoint, &mut config),
                Err(DmarError::InvalidBusRange)
            );
        }
    }

    #[test]
    fn downstream_scope_and_conflicting_endpoint_do_not_pick_a_unit() {
        let mut table = [0; 98];
        table[..90].copy_from_slice(&routing_dmar());
        table[4..8].copy_from_slice(&98u32.to_le_bytes());
        table[64] = 2;
        table[76..78].copy_from_slice(&24u16.to_le_bytes());
        table[78] = 0;
        table[90..].copy_from_slice(&[1, 8, 0, 0, 0, 8, 14, 0]);
        finalize_table(&mut table);
        let endpoint = DeviceAddress::new(0, 8, 14, 0).unwrap();
        let mut config = BridgeWindows { subordinate: 8 };
        let topology = DmarTopology::<2, 2>::parse(&table).unwrap();
        assert_eq!(
            topology.route_for_requester(endpoint, &mut config),
            Err(DmarError::AmbiguousUnit)
        );
        table[90] = 5;
        finalize_table(&mut table);
        let topology = DmarTopology::<2, 2>::parse(&table).unwrap();
        assert_eq!(
            topology.route_for_requester(endpoint, &mut config),
            Err(DmarError::UnsupportedRequesterScope)
        );
    }

    #[test]
    fn interrupt_only_scope_never_claims_a_pci_dma_requester() {
        let mut table = routing_dmar();
        table[64] = 3;
        finalize_table(&mut table);
        let topology = DmarTopology::<2, 2>::parse(&table).unwrap();
        let route = topology
            .route_for_requester(
                DeviceAddress::new(0, 8, 14, 0).unwrap(),
                &mut BridgeWindows { subordinate: 8 },
            )
            .unwrap();
        assert_eq!(route.register_base().get(), 0xfeda_0000);

        let mut invalid = dmar();
        invalid[64] = 2;
        finalize_table(&mut invalid);
        assert_eq!(
            DmarTopology::<2, 2>::parse(&invalid),
            Err(DmarError::InvalidScope)
        );
    }

    #[test]
    fn complete_routes_cover_every_live_unit_exactly_once() {
        let topology = DmarTopology::<2, 2>::parse(&routing_dmar()).unwrap();
        let explicit = DeviceAddress::new(0, 5, 1, 0).unwrap();
        let fallback = DeviceAddress::new(0, 7, 2, 0).unwrap();
        let mut config = Config {
            bridge_header: 1 << 16,
        };
        let complete = topology
            .complete_routes([explicit, fallback], &mut config)
            .unwrap();
        assert_eq!(complete.routes()[0].register_base().get(), 0xfed9_0000);
        assert_eq!(complete.routes()[1].register_base().get(), 0xfeda_0000);

        assert_eq!(
            topology.complete_routes([explicit], &mut config),
            Err(DmarError::IncompleteUnitCoverage)
        );
        assert_eq!(
            topology.complete_routes([fallback, fallback], &mut config),
            Err(DmarError::DuplicateUnitCoverage)
        );
    }

    #[test]
    fn route_proof_rejects_nonexistent_requester() {
        let topology = DmarTopology::<2, 2>::parse(&routing_dmar()).unwrap();
        let missing = DeviceAddress::new(0, 9, 0, 0).unwrap();
        let mut config = Config {
            bridge_header: 1 << 16,
        };
        assert_eq!(
            topology.route_for_requester(missing, &mut config),
            Err(DmarError::MissingDevice)
        );
    }

    #[test]
    fn rejects_firmware_path_through_non_bridge_function() {
        let topology = DmarTopology::<2, 2>::parse(&routing_dmar()).unwrap();
        let unit = topology.units().next().unwrap();
        let scope = topology.scopes(unit).next().unwrap();
        let mut config = Config { bridge_header: 0 };
        assert_eq!(
            topology.resolve_scope(0, scope, &mut config),
            Err(DmarError::NotPciBridge)
        );
    }

    #[test]
    fn deny_clears_dma_permissions_and_completes_both_invalidations() {
        let physical = PhysAddr::new(0x70_0000).unwrap();
        let mut leaf = physical.get() | VTD_PERMISSION_MASK;
        let invalidator = VtdInvalidator::new(Registers::new(false), 4).unwrap();
        let mut dma = unsafe { VtdDmaIsolation::new(physical, &mut leaf, invalidator).unwrap() };
        assert_eq!(
            dma.deny_and_invalidate(physical),
            GranuleHardwareOutcome::Applied
        );
        let (leaf, _) = dma.into_parts();
        assert_eq!(*leaf & VTD_PERMISSION_MASK, 0);
    }

    #[test]
    fn iotlb_timeout_after_leaf_write_is_fail_stop() {
        let physical = PhysAddr::new(0x80_0000).unwrap();
        let mut leaf = physical.get() | VTD_PERMISSION_MASK;
        let invalidator = VtdInvalidator::new(Registers::new(true), 2).unwrap();
        let mut dma = unsafe { VtdDmaIsolation::new(physical, &mut leaf, invalidator).unwrap() };
        assert_eq!(
            dma.deny_and_invalidate(physical),
            GranuleHardwareOutcome::FailStop
        );
    }

    #[test]
    fn snapshots_and_explicitly_acknowledges_primary_fault() {
        let mut registers = Registers::new(false);
        registers.fault_status = 1 << 1;
        registers.values[0x400 / 8] = 0x1234_5000;
        registers.values[0x408 / 8] = FAULT_VALID | (1 << 62) | (0x25 << 32) | 0x031a;
        let mut invalidator = VtdInvalidator::new(registers, 4).unwrap();
        assert_eq!(invalidator.ready(), Err(VtdError::FaultPending));
        let snapshot = invalidator.snapshot_fault().unwrap();
        assert_eq!(snapshot.requester_id, 0x031a);
        assert_eq!(snapshot.reason, 0x25);
        assert!(snapshot.read);
        assert_eq!(snapshot.address, 0x1234_5000);
        invalidator.acknowledge_fault(snapshot).unwrap();
        assert_eq!(invalidator.snapshot_fault(), None);
        assert_eq!(invalidator.ready(), Ok(()));
    }

    #[test]
    fn fault_raised_after_dma_leaf_write_is_fail_stop() {
        let physical = PhysAddr::new(0x90_0000).unwrap();
        let mut leaf = physical.get() | VTD_PERMISSION_MASK;
        let mut registers = Registers::new(false);
        registers.fault_on_iotlb = true;
        let invalidator = VtdInvalidator::new(registers, 4).unwrap();
        let mut dma = unsafe { VtdDmaIsolation::new(physical, &mut leaf, invalidator).unwrap() };
        assert_eq!(
            dma.deny_and_invalidate(physical),
            GranuleHardwareOutcome::FailStop
        );
    }

    #[test]
    fn multi_unit_preflight_failure_preserves_every_leaf() {
        let physical = PhysAddr::new(0xa0_0000).unwrap();
        let mut first_leaf = physical.get() | VTD_PERMISSION_MASK;
        let mut second_leaf = physical.get() | VTD_PERMISSION_MASK;
        let first = unsafe {
            VtdDmaIsolation::new(
                physical,
                &mut first_leaf,
                VtdInvalidator::new(Registers::new(false), 4).unwrap(),
            )
            .unwrap()
        };
        let mut unhealthy = Registers::new(false);
        unhealthy.fault_status = 1 << 6;
        let second = unsafe {
            VtdDmaIsolation::new(
                physical,
                &mut second_leaf,
                VtdInvalidator::new(unhealthy, 4).unwrap(),
            )
            .unwrap()
        };
        let mut set = VtdDmaSet::<_, 2>::new(physical);
        unsafe {
            set.push(first).unwrap();
            set.push(second).unwrap();
        }
        assert_eq!(
            set.deny_and_invalidate(physical),
            GranuleHardwareOutcome::Rejected
        );
        let mut units = set.into_units();
        let (first_leaf, _) = units[0].take().unwrap().into_parts();
        let (second_leaf, _) = units[1].take().unwrap().into_parts();
        assert_eq!(*first_leaf & VTD_PERMISSION_MASK, VTD_PERMISSION_MASK);
        assert_eq!(*second_leaf & VTD_PERMISSION_MASK, VTD_PERMISSION_MASK);
    }

    #[test]
    fn multi_unit_failure_revokes_all_and_attempts_remaining_flushes() {
        let physical = PhysAddr::new(0xb0_0000).unwrap();
        let mut first_leaf = physical.get() | VTD_PERMISSION_MASK;
        let mut second_leaf = physical.get() | VTD_PERMISSION_MASK;
        let first = unsafe {
            VtdDmaIsolation::new(
                physical,
                &mut first_leaf,
                VtdInvalidator::new(Registers::new(true), 2).unwrap(),
            )
            .unwrap()
        };
        let second = unsafe {
            VtdDmaIsolation::new(
                physical,
                &mut second_leaf,
                VtdInvalidator::new(Registers::new(false), 2).unwrap(),
            )
            .unwrap()
        };
        let mut set = VtdDmaSet::<_, 2>::new(physical);
        unsafe {
            set.push(first).unwrap();
            set.push(second).unwrap();
        }
        assert_eq!(
            set.deny_and_invalidate(physical),
            GranuleHardwareOutcome::FailStop
        );
        let mut units = set.into_units();
        let (first_leaf, _) = units[0].take().unwrap().into_parts();
        let (second_leaf, second_invalidator) = units[1].take().unwrap().into_parts();
        assert_eq!(*first_leaf & VTD_PERMISSION_MASK, 0);
        assert_eq!(*second_leaf & VTD_PERMISSION_MASK, 0);
        let second_registers = second_invalidator.into_registers();
        assert_ne!(
            (second_registers.values[0x208 / 8] >> IOTLB_ACTUAL_SHIFT) & ACTUAL_MASK,
            0
        );
    }
}
