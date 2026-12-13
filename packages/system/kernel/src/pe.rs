use crate::{FrameAllocator, MemoryError, PAGE_SIZE, PhysAddr};

mod file_inspection;
pub use file_inspection::{PeFileInspection, PeFileSection};

const DOS_MAGIC: u16 = 0x5a4d;
const PE_SIGNATURE: u32 = 0x0000_4550;
const MACHINE_X86_64: u16 = 0x8664;
const OPTIONAL_MAGIC_PE32_PLUS: u16 = 0x020b;
const COFF_EXECUTABLE: u16 = 0x0002;
const DLL_NX_COMPAT: u16 = 0x0100;
const SECTION_EXECUTE: u32 = 0x2000_0000;
const SECTION_READ: u32 = 0x4000_0000;
const SECTION_WRITE: u32 = 0x8000_0000;
const SECTION_RECORD_BYTES: usize = 40;
pub const MAX_PE_SECTIONS: usize = 32;
pub const MAX_PE_IMAGE_BYTES: u32 = 512 * 1024 * 1024;
pub const MAX_PE_RELOCATIONS: usize = 65_536;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PeError {
    Truncated,
    InvalidDosHeader,
    InvalidSignature,
    UnsupportedMachine,
    InvalidCoffHeader,
    InvalidOptionalHeader,
    InvalidAlignment,
    InvalidImageSize,
    TooManySections,
    InvalidSection,
    OverlappingSections,
    WritableExecutableSection,
    EntryPointNotExecutable,
    InvalidDestination,
    UnsupportedImports,
    InvalidRelocations,
    RelocationsRequired,
    RelocationOverflow,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PeLoadRegion {
    virtual_address: u32,
    pages: u32,
    readable: bool,
    writable: bool,
    executable: bool,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PeAllocatedRegion {
    load: PeLoadRegion,
    physical_start: PhysAddr,
}

impl PeAllocatedRegion {
    pub const fn load(self) -> PeLoadRegion {
        self.load
    }
    pub const fn physical_start(self) -> PhysAddr {
        self.physical_start
    }
    /// Binds one validated load region to its position in a contiguous
    /// materialized PE allocation.
    pub fn from_contiguous_image(
        load: PeLoadRegion,
        image_physical: PhysAddr,
        image_pages: u64,
    ) -> Result<Self, PeAllocationError> {
        let image_bytes = image_pages
            .checked_mul(PAGE_SIZE)
            .ok_or(PeAllocationError::InvalidPlan(PeError::InvalidImageSize))?;
        let offset = u64::from(load.virtual_address);
        let region_bytes = u64::from(load.pages)
            .checked_mul(PAGE_SIZE)
            .ok_or(PeAllocationError::InvalidPlan(PeError::InvalidImageSize))?;
        if offset
            .checked_add(region_bytes)
            .is_none_or(|end| end > image_bytes)
        {
            return Err(PeAllocationError::InvalidPlan(PeError::InvalidImageSize));
        }
        let physical_start = PhysAddr::new(
            image_physical
                .get()
                .checked_add(offset)
                .ok_or(PeAllocationError::InvalidPlan(PeError::InvalidImageSize))?,
        )
        .map_err(PeAllocationError::Memory)?;
        Ok(Self {
            load,
            physical_start,
        })
    }
    #[cfg(test)]
    pub(crate) const fn test_value(load: PeLoadRegion, physical_start: PhysAddr) -> Self {
        Self {
            load,
            physical_start,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PeAllocationError {
    InvalidPlan(PeError),
    Memory(MemoryError),
    OutputTooSmall,
}

impl PeLoadRegion {
    #[cfg(test)]
    pub(crate) const fn test_value(
        virtual_address: u32,
        pages: u32,
        writable: bool,
        executable: bool,
    ) -> Self {
        Self {
            virtual_address,
            pages,
            readable: true,
            writable,
            executable,
        }
    }
    pub const fn virtual_address(self) -> u32 {
        self.virtual_address
    }
    pub const fn pages(self) -> u32 {
        self.pages
    }
    pub const fn readable(self) -> bool {
        self.readable
    }
    pub const fn writable(self) -> bool {
        self.writable
    }
    pub const fn executable(self) -> bool {
        self.executable
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PeSection {
    virtual_address: u32,
    virtual_size: u32,
    file_offset: u32,
    file_size: u32,
    characteristics: u32,
}

impl PeSection {
    pub const fn virtual_address(self) -> u32 {
        self.virtual_address
    }
    pub const fn virtual_size(self) -> u32 {
        self.virtual_size
    }
    pub const fn file_offset(self) -> u32 {
        self.file_offset
    }
    pub const fn file_size(self) -> u32 {
        self.file_size
    }
    pub const fn readable(self) -> bool {
        self.characteristics & SECTION_READ != 0
    }
    pub const fn writable(self) -> bool {
        self.characteristics & SECTION_WRITE != 0
    }
    pub const fn executable(self) -> bool {
        self.characteristics & SECTION_EXECUTE != 0
    }
}

pub struct PeImage<'a> {
    encoded: &'a [u8],
    image_base: u64,
    entry_rva: u32,
    image_size: u32,
    headers_size: u32,
    sections: &'a [[u8; SECTION_RECORD_BYTES]],
    relocation_rva: u32,
    relocation_size: u32,
}

impl<'a> PeImage<'a> {
    pub fn parse(encoded: &'a [u8]) -> Result<Self, PeError> {
        Self::parse_with_limit(encoded, MAX_PE_IMAGE_BYTES)
    }

    pub fn parse_with_limit(encoded: &'a [u8], maximum_image_bytes: u32) -> Result<Self, PeError> {
        Self::parse_structure(encoded, maximum_image_bytes, |_, _, _, imports| {
            if imports != (0, 0) {
                return Err(PeError::UnsupportedImports);
            }
            Ok(())
        })
        .map(|(image, ())| image)
    }

    // A private hook shares layout validation while the standard entry points
    // continue to refuse imports before section and relocation processing.
    fn parse_structure<T>(
        encoded: &'a [u8],
        maximum_image_bytes: u32,
        inspect_headers: impl FnOnce(&'a [u8], u32, u16, (u32, u32)) -> Result<T, PeError>,
    ) -> Result<(Self, T), PeError> {
        if maximum_image_bytes == 0 || maximum_image_bytes > MAX_PE_IMAGE_BYTES {
            return Err(PeError::InvalidImageSize);
        }
        if read_u16(encoded, 0)? != DOS_MAGIC {
            return Err(PeError::InvalidDosHeader);
        }
        let pe = read_u32(encoded, 0x3c)? as usize;
        if pe < 0x40 || read_u32(encoded, pe)? != PE_SIGNATURE {
            return Err(PeError::InvalidSignature);
        }
        let coff = fixed_prefix_at::<24>(encoded, pe)?;
        if u16::from_le_bytes(coff[4..6].try_into().unwrap()) != MACHINE_X86_64 {
            return Err(PeError::UnsupportedMachine);
        }
        let section_count = u16::from_le_bytes(coff[6..8].try_into().unwrap()) as usize;
        if section_count == 0 || section_count > MAX_PE_SECTIONS {
            return Err(PeError::TooManySections);
        }
        let coff_flags = u16::from_le_bytes(coff[22..24].try_into().unwrap());
        if coff_flags & COFF_EXECUTABLE == 0 {
            return Err(PeError::InvalidCoffHeader);
        }
        let optional_size = u16::from_le_bytes(coff[20..22].try_into().unwrap()) as usize;
        if optional_size < 112 {
            return Err(PeError::InvalidOptionalHeader);
        }
        let optional = pe.checked_add(24).ok_or(PeError::Truncated)?;
        let section_table = optional
            .checked_add(optional_size)
            .ok_or(PeError::Truncated)?;
        let table_bytes = section_count * SECTION_RECORD_BYTES;
        let table_end = section_table
            .checked_add(table_bytes)
            .ok_or(PeError::Truncated)?;
        let sections = encoded
            .get(section_table..table_end)
            .ok_or(PeError::Truncated)?
            .as_chunks::<SECTION_RECORD_BYTES>()
            .0;
        let header = fixed_prefix_at::<112>(encoded, optional)?;
        if u16::from_le_bytes(header[..2].try_into().unwrap()) != OPTIONAL_MAGIC_PE32_PLUS
            || u16::from_le_bytes(header[70..72].try_into().unwrap()) & DLL_NX_COMPAT == 0
        {
            return Err(PeError::InvalidOptionalHeader);
        }
        let entry_rva = u32::from_le_bytes(header[16..20].try_into().unwrap());
        let image_base = u64::from_le_bytes(header[24..32].try_into().unwrap());
        let section_alignment = u32::from_le_bytes(header[32..36].try_into().unwrap());
        let file_alignment = u32::from_le_bytes(header[36..40].try_into().unwrap());
        let image_size = u32::from_le_bytes(header[56..60].try_into().unwrap());
        let headers_size = u32::from_le_bytes(header[60..64].try_into().unwrap());
        let directory_count = u32::from_le_bytes(header[108..112].try_into().unwrap());
        let optional_header = &encoded[optional..section_table];
        let imports = directory::<1>(optional_header, directory_count)?;
        let metadata = inspect_headers(optional_header, directory_count, coff_flags, imports)?;
        let (relocation_rva, relocation_size) = directory::<5>(optional_header, directory_count)?;
        if section_alignment < 4096
            || !section_alignment.is_power_of_two()
            || !(512..=65_536).contains(&file_alignment)
            || !file_alignment.is_power_of_two()
            || headers_size == 0
            || !headers_size.is_multiple_of(file_alignment)
            || headers_size as usize > encoded.len()
            || table_end > headers_size as usize
        {
            return Err(PeError::InvalidAlignment);
        }
        if entry_rva == 0
            || image_size == 0
            || image_size > maximum_image_bytes
            || encoded.len() > maximum_image_bytes as usize
            || !image_size.is_multiple_of(section_alignment)
            || headers_size > image_size
            || !image_base.is_multiple_of(65_536)
            || image_base.checked_add(image_size as u64).is_none()
        {
            return Err(PeError::InvalidImageSize);
        }
        let image = Self {
            encoded,
            image_base,
            entry_rva,
            image_size,
            headers_size,
            sections,
            relocation_rva,
            relocation_size,
        };
        let mut entry_is_executable = false;
        for left_index in 0..section_count {
            let left = image.section(left_index)?;
            validate_section(
                left,
                encoded.len(),
                headers_size,
                image_size,
                section_alignment,
                file_alignment,
            )?;
            let left_end = section_end(left)?;
            if left.executable() && entry_rva >= left.virtual_address && entry_rva < left_end {
                entry_is_executable = true;
            }
            for right_index in 0..left_index {
                let right = image.section(right_index)?;
                if overlaps(
                    left.virtual_address,
                    left_end,
                    right.virtual_address,
                    section_end(right)?,
                ) || (left.file_size != 0
                    && right.file_size != 0
                    && overlaps(
                        left.file_offset,
                        file_end(left)?,
                        right.file_offset,
                        file_end(right)?,
                    ))
                {
                    return Err(PeError::OverlappingSections);
                }
            }
        }
        if !entry_is_executable {
            return Err(PeError::EntryPointNotExecutable);
        }
        image.validate_relocations()?;
        Ok((image, metadata))
    }

    pub const fn image_base(&self) -> u64 {
        self.image_base
    }
    pub const fn entry_rva(&self) -> u32 {
        self.entry_rva
    }
    pub const fn image_size(&self) -> u32 {
        self.image_size
    }
    pub const fn headers_size(&self) -> u32 {
        self.headers_size
    }
    pub const fn section_count(&self) -> usize {
        self.sections.len()
    }
    pub const fn load_region_count(&self) -> usize {
        self.section_count() + 1
    }
    /// Returns the final mapping plan. Region zero covers PE headers and is
    /// always read-only and non-executable; each later region mirrors one
    /// validated section. The caller must populate memory under NX mappings,
    /// then atomically replace them with these permissions.
    pub fn load_region(&self, index: usize) -> Result<PeLoadRegion, PeError> {
        if index == 0 {
            return Ok(PeLoadRegion {
                virtual_address: 0,
                pages: pages_for(self.headers_size)?,
                readable: true,
                writable: false,
                executable: false,
            });
        }
        let section = self.section(index.checked_sub(1).ok_or(PeError::InvalidSection)?)?;
        Ok(PeLoadRegion {
            virtual_address: section.virtual_address,
            pages: pages_for(section.virtual_size)?,
            readable: section.readable(),
            writable: section.writable(),
            executable: section.executable(),
        })
    }
    /// Reserves physical backing for every header/section run. Any allocation
    /// failure is boot-fatal because the monotonic early allocator deliberately
    /// does not roll back or reuse partially reserved frames.
    pub fn allocate_load_regions(
        &self,
        allocator: &mut FrameAllocator<'_>,
        output: &mut [Option<PeAllocatedRegion>],
    ) -> Result<usize, PeAllocationError> {
        let count = self.load_region_count();
        if output.len() < count {
            return Err(PeAllocationError::OutputTooSmall);
        }
        output.fill(None);
        for (index, slot) in output[..count].iter_mut().enumerate() {
            let load = self
                .load_region(index)
                .map_err(PeAllocationError::InvalidPlan)?;
            let physical_start = allocator
                .allocate_contiguous(load.pages as u64, 1)
                .map_err(PeAllocationError::Memory)?;
            *slot = Some(PeAllocatedRegion {
                load,
                physical_start,
            });
        }
        Ok(count)
    }
    /// Materializes the preferred-base image without allocation. The buffer
    /// must be exactly `SizeOfImage`; exact sizing prevents stale adjacent
    /// bytes from accidentally becoming part of the executable measurement.
    pub fn materialize(&self, destination: &mut [u8]) -> Result<u64, PeError> {
        self.materialize_at(destination, self.image_base)
    }
    pub fn materialize_at(&self, destination: &mut [u8], load_base: u64) -> Result<u64, PeError> {
        if destination.len() != self.image_size as usize {
            return Err(PeError::InvalidDestination);
        }
        // UEFI AllocatePages guarantees page alignment, not the PE section
        // alignment chosen by the linker. Relocation makes any 4 KiB-aligned
        // physical load address valid; requiring 64 KiB rejected legitimate
        // firmware allocations without adding a security property.
        if !load_base.is_multiple_of(4_096)
            || load_base.checked_add(self.image_size as u64).is_none()
        {
            return Err(PeError::InvalidDestination);
        }
        if load_base != self.image_base && self.relocation_size == 0 {
            return Err(PeError::RelocationsRequired);
        }
        destination.fill(0);
        let headers = self.headers_size as usize;
        destination[..headers].copy_from_slice(&self.encoded[..headers]);
        for index in 0..self.section_count() {
            let section = self.section(index)?;
            let source = self.section_data(section)?;
            let start = section.virtual_address as usize;
            let end = start
                .checked_add(source.len())
                .ok_or(PeError::InvalidDestination)?;
            destination
                .get_mut(start..end)
                .ok_or(PeError::InvalidDestination)?
                .copy_from_slice(source);
        }
        if load_base != self.image_base {
            self.apply_relocations(destination, load_base)?;
        }
        load_base
            .checked_add(self.entry_rva as u64)
            .ok_or(PeError::InvalidImageSize)
    }

    /// True when the parsed image carries a real DIR64 base relocation.
    /// Padding-only relocation tables do not qualify for a required ASLR policy.
    pub fn has_base_relocations(&self) -> bool {
        if self.relocation_size == 0 {
            return false;
        }
        let Ok(bytes) = self.rva_file_data(self.relocation_rva, self.relocation_size) else {
            return false;
        };
        let mut found = false;
        walk_relocations(bytes, self.image_size, |_, kind| {
            found |= kind == 10;
            Ok(())
        })
        .is_ok()
            && found
    }

    fn validate_relocations(&self) -> Result<(), PeError> {
        if (self.relocation_rva == 0) != (self.relocation_size == 0) {
            return Err(PeError::InvalidRelocations);
        }
        if self.relocation_size == 0 {
            return Ok(());
        }
        let bytes = self.rva_file_data(self.relocation_rva, self.relocation_size)?;
        walk_relocations(bytes, self.image_size, |_, _| Ok(()))
    }
    fn apply_relocations(&self, destination: &mut [u8], load_base: u64) -> Result<(), PeError> {
        let bytes = self.rva_file_data(self.relocation_rva, self.relocation_size)?;
        let preferred = self.image_base;
        walk_relocations(bytes, self.image_size, |target, kind| {
            if kind == 0 {
                return Ok(());
            }
            let at = target as usize;
            let value = u64::from_le_bytes(
                destination[at..at + 8]
                    .try_into()
                    .map_err(|_| PeError::InvalidRelocations)?,
            );
            if value == 0 {
                return Ok(());
            }
            let relative = value
                .checked_sub(preferred)
                .filter(|offset| *offset < self.image_size as u64)
                .ok_or(PeError::RelocationOverflow)?;
            let relocated = load_base
                .checked_add(relative)
                .ok_or(PeError::RelocationOverflow)?;
            destination[at..at + 8].copy_from_slice(&relocated.to_le_bytes());
            Ok(())
        })
    }
    fn rva_file_data(&self, rva: u32, size: u32) -> Result<&'a [u8], PeError> {
        let end = rva.checked_add(size).ok_or(PeError::InvalidRelocations)?;
        for index in 0..self.section_count() {
            let section = self.section(index)?;
            let raw_end = section
                .virtual_address
                .checked_add(section.file_size)
                .ok_or(PeError::InvalidRelocations)?;
            if rva >= section.virtual_address && end <= raw_end {
                let offset = section
                    .file_offset
                    .checked_add(rva - section.virtual_address)
                    .ok_or(PeError::InvalidRelocations)? as usize;
                return self
                    .encoded
                    .get(offset..offset + size as usize)
                    .ok_or(PeError::InvalidRelocations);
            }
        }
        Err(PeError::InvalidRelocations)
    }
    pub fn section(&self, index: usize) -> Result<PeSection, PeError> {
        let record = self.sections.get(index).ok_or(PeError::InvalidSection)?;
        let file_size = u32::from_le_bytes(record[16..20].try_into().unwrap());
        Ok(PeSection {
            virtual_size: u32::from_le_bytes(record[8..12].try_into().unwrap()).max(file_size),
            virtual_address: u32::from_le_bytes(record[12..16].try_into().unwrap()),
            file_size,
            file_offset: u32::from_le_bytes(record[20..24].try_into().unwrap()),
            characteristics: u32::from_le_bytes(record[36..40].try_into().unwrap()),
        })
    }
    pub fn has_file_backed_rx_entry(&self) -> Result<bool, PeError> {
        for index in 0..self.section_count() {
            let section = self.section(index)?;
            let raw = self.sections.get(index).ok_or(PeError::InvalidSection)?;
            let logical_bytes = u32::from_le_bytes(raw[8..12].try_into().unwrap());
            if section.readable() && section.executable() && !section.writable()
                && self.entry_rva.checked_sub(section.virtual_address)
                    .is_some_and(|offset| offset < logical_bytes.min(section.file_size)) {
                return Ok(true);
            }
        }
        Ok(false)
    }

    const ENDBR64: [u8; 4] = [0xf3, 0x0f, 0x1e, 0xfa];

    /// Check the linked PE entry landing instruction, not the presence of
    /// ENDBR64 somewhere in the image. This proves neither coverage of
    /// other indirect targets nor processor IBT or shadow-stack enforcement.
    pub fn has_ibt_entry(&self) -> bool {
        for index in 0..self.section_count() {
            let Ok(section) = self.section(index) else { return false };
            if !section.executable() || section.writable() {
                continue;
            }
            let Some(offset) = self.entry_rva().checked_sub(section.virtual_address()) else {
                continue;
            };
            let Ok(data) = self.section_data(section) else { return false };
            if data.get(offset as usize..).is_some_and(|tail| tail.starts_with(&Self::ENDBR64)) {
                return true;
            }
        }
        false
    }

    /// Recheck the execution bytes after any load-time fixups.
    pub fn has_materialized_ibt_entry(&self, image: &[u8]) -> bool {
        image.len() == self.image_size() as usize
            && image.get(self.entry_rva() as usize..)
                .is_some_and(|tail| tail.starts_with(&Self::ENDBR64))
    }

    pub fn section_data(&self, section: PeSection) -> Result<&'a [u8], PeError> {
        let start = section.file_offset as usize;
        let end = start
            .checked_add(section.file_size as usize)
            .ok_or(PeError::InvalidSection)?;
        self.encoded.get(start..end).ok_or(PeError::InvalidSection)
    }
}

fn validate_section(
    section: PeSection,
    file_length: usize,
    headers_size: u32,
    image_size: u32,
    section_alignment: u32,
    file_alignment: u32,
) -> Result<(), PeError> {
    if section.virtual_size == 0
        || section.virtual_address < headers_size
        || !section.virtual_address.is_multiple_of(section_alignment)
        || section_end(section)? > image_size
        || section.writable() && section.executable()
        || section.executable() && !section.readable()
        || section.writable() && !section.readable()
        || !(section.readable() || section.writable() || section.executable())
    {
        return Err(if section.writable() && section.executable() {
            PeError::WritableExecutableSection
        } else {
            PeError::InvalidSection
        });
    }
    if section.file_size != 0 {
        if section.file_offset < headers_size
            || !section.file_offset.is_multiple_of(file_alignment)
            || !section.file_size.is_multiple_of(file_alignment)
            || file_end(section)? as usize > file_length
        {
            return Err(PeError::InvalidSection);
        }
    } else if section.file_offset != 0 {
        return Err(PeError::InvalidSection);
    }
    Ok(())
}

fn section_end(section: PeSection) -> Result<u32, PeError> {
    section
        .virtual_address
        .checked_add(section.virtual_size)
        .ok_or(PeError::InvalidSection)
}
fn file_end(section: PeSection) -> Result<u32, PeError> {
    section
        .file_offset
        .checked_add(section.file_size)
        .ok_or(PeError::InvalidSection)
}
fn pages_for(bytes: u32) -> Result<u32, PeError> {
    bytes
        .checked_add(4095)
        .map(|value| value / 4096)
        .filter(|pages| *pages != 0)
        .ok_or(PeError::InvalidSection)
}
fn directory<const INDEX: usize>(optional: &[u8], count: u32) -> Result<(u32, u32), PeError> {
    if count as usize <= INDEX {
        return Ok((0, 0));
    }
    let at = const { 112usize + INDEX * 8 };
    let record = fixed_prefix_at::<8>(optional, at).map_err(|_| PeError::InvalidOptionalHeader)?;
    Ok(split_u32_pair(record))
}

fn split_u32_pair(record: &[u8; 8]) -> (u32, u32) {
    (
        u32::from_le_bytes(record[..4].try_into().unwrap()),
        u32::from_le_bytes(record[4..].try_into().unwrap()),
    )
}
fn walk_relocations(
    mut bytes: &[u8],
    image_size: u32,
    mut visit: impl FnMut(u32, u16) -> Result<(), PeError>,
) -> Result<(), PeError> {
    let mut count = 0usize;
    while !bytes.is_empty() {
        let Some(header) = bytes.first_chunk::<8>() else {
            return Err(PeError::InvalidRelocations);
        };
        let (page, block_size) = split_u32_pair(header);
        let block_size = block_size as usize;
        if block_size < 8
            || block_size > bytes.len()
            || !block_size.is_multiple_of(2)
            || !page.is_multiple_of(4096)
        {
            return Err(PeError::InvalidRelocations);
        }
        for entry in bytes[8..block_size].as_chunks::<2>().0 {
            // The previous iteration left count at or below MAX_PE_RELOCATIONS.
            count += 1;
            if count > MAX_PE_RELOCATIONS {
                return Err(PeError::InvalidRelocations);
            }
            let encoded = u16::from_le_bytes([entry[0], entry[1]]);
            let kind = encoded >> 12;
            if kind != 0 && kind != 10 {
                return Err(PeError::InvalidRelocations);
            }
            let target = page
                .checked_add((encoded & 0x0fff) as u32)
                .ok_or(PeError::InvalidRelocations)?;
            if kind == 10 && target.checked_add(8).is_none_or(|end| end > image_size) {
                return Err(PeError::InvalidRelocations);
            }
            visit(target, kind)?;
        }
        bytes = &bytes[block_size..];
    }
    Ok(())
}
const fn overlaps(a_start: u32, a_end: u32, b_start: u32, b_end: u32) -> bool {
    a_start < b_end && b_start < a_end
}
fn read_u16(bytes: &[u8], at: usize) -> Result<u16, PeError> {
    Ok(u16::from_le_bytes(
        bytes
            .get(at..at.checked_add(2).ok_or(PeError::Truncated)?)
            .ok_or(PeError::Truncated)?
            .try_into()
            .map_err(|_| PeError::Truncated)?,
    ))
}
fn read_u32(bytes: &[u8], at: usize) -> Result<u32, PeError> {
    Ok(u32::from_le_bytes(
        bytes
            .get(at..at.checked_add(4).ok_or(PeError::Truncated)?)
            .ok_or(PeError::Truncated)?
            .try_into()
            .map_err(|_| PeError::Truncated)?,
    ))
}
/// Prove a complete record once so field reads use only fixed array offsets.
fn fixed_prefix_at<const N: usize>(bytes: &[u8], at: usize) -> Result<&[u8; N], PeError> {
    bytes
        .get(at..)
        .and_then(|remaining| remaining.first_chunk())
        .ok_or(PeError::Truncated)
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::{MemoryKind, MemoryMap, MemoryRegion};

    pub(crate) fn valid_pe() -> [u8; 1024] {
        let mut pe = [0u8; 1024];
        pe[0..2].copy_from_slice(&DOS_MAGIC.to_le_bytes());
        pe[0x3c..0x40].copy_from_slice(&0x80u32.to_le_bytes());
        pe[0x80..0x84].copy_from_slice(&PE_SIGNATURE.to_le_bytes());
        pe[0x84..0x86].copy_from_slice(&MACHINE_X86_64.to_le_bytes());
        pe[0x86..0x88].copy_from_slice(&1u16.to_le_bytes());
        pe[0x94..0x96].copy_from_slice(&240u16.to_le_bytes());
        pe[0x96..0x98].copy_from_slice(&COFF_EXECUTABLE.to_le_bytes());
        let optional = 0x98;
        pe[optional..optional + 2].copy_from_slice(&OPTIONAL_MAGIC_PE32_PLUS.to_le_bytes());
        pe[optional + 16..optional + 20].copy_from_slice(&0x1000u32.to_le_bytes());
        pe[optional + 24..optional + 32].copy_from_slice(&0x0000_0001_4000_0000u64.to_le_bytes());
        pe[optional + 32..optional + 36].copy_from_slice(&0x1000u32.to_le_bytes());
        pe[optional + 36..optional + 40].copy_from_slice(&0x200u32.to_le_bytes());
        pe[optional + 56..optional + 60].copy_from_slice(&0x2000u32.to_le_bytes());
        pe[optional + 60..optional + 64].copy_from_slice(&0x200u32.to_le_bytes());
        pe[optional + 70..optional + 72].copy_from_slice(&DLL_NX_COMPAT.to_le_bytes());
        let section = optional + 240;
        pe[section..section + 5].copy_from_slice(b".text");
        pe[section + 8..section + 12].copy_from_slice(&0x20u32.to_le_bytes());
        pe[section + 12..section + 16].copy_from_slice(&0x1000u32.to_le_bytes());
        pe[section + 16..section + 20].copy_from_slice(&0x200u32.to_le_bytes());
        pe[section + 20..section + 24].copy_from_slice(&0x200u32.to_le_bytes());
        pe[section + 36..section + 40]
            .copy_from_slice(&(SECTION_READ | SECTION_EXECUTE).to_le_bytes());
        pe
    }

    pub(crate) fn relocatable_pe() -> [u8; 1536] {
        let mut pe = [0u8; 1536];
        pe[..1024].copy_from_slice(&valid_pe());
        pe[0x86..0x88].copy_from_slice(&2u16.to_le_bytes());
        let optional = 0x98;
        pe[optional + 56..optional + 60].copy_from_slice(&0x3000u32.to_le_bytes());
        pe[optional + 108..optional + 112].copy_from_slice(&6u32.to_le_bytes());
        let directory = optional + 112 + 5 * 8;
        pe[directory..directory + 4].copy_from_slice(&0x2000u32.to_le_bytes());
        pe[directory + 4..directory + 8].copy_from_slice(&12u32.to_le_bytes());
        let section = optional + 240 + 40;
        pe[section..section + 6].copy_from_slice(b".reloc");
        pe[section + 8..section + 12].copy_from_slice(&12u32.to_le_bytes());
        pe[section + 12..section + 16].copy_from_slice(&0x2000u32.to_le_bytes());
        pe[section + 16..section + 20].copy_from_slice(&0x200u32.to_le_bytes());
        pe[section + 20..section + 24].copy_from_slice(&0x400u32.to_le_bytes());
        pe[section + 36..section + 40].copy_from_slice(&SECTION_READ.to_le_bytes());
        pe[0x200..0x208].copy_from_slice(&0x0000_0001_4000_1234u64.to_le_bytes());
        pe[0x400..0x404].copy_from_slice(&0x1000u32.to_le_bytes());
        pe[0x404..0x408].copy_from_slice(&12u32.to_le_bytes());
        pe[0x408..0x40a].copy_from_slice(&0xa000u16.to_le_bytes());
        pe
    }

    #[test]
    fn observed_entry_must_be_inside_logical_and_file_backed_code() {
        let mut bytes = valid_pe();
        assert_eq!(PeImage::parse(&bytes).unwrap().has_file_backed_rx_entry(), Ok(true));
        // The raw section extends to 0x1200, but its linked code ends at 0x1020.
        bytes[0xa8..0xac].copy_from_slice(&0x1020u32.to_le_bytes());
        assert_eq!(PeImage::parse(&bytes).unwrap().has_file_backed_rx_entry(), Ok(false));
    }

    #[test]
    fn ibt_landing_pad_must_start_at_the_exact_linked_entry() {
        let mut pe = valid_pe();
        let endbr64 = [0xf3, 0x0f, 0x1e, 0xfa];
        pe[0x204..0x208].copy_from_slice(&endbr64);
        assert!(!PeImage::parse(&pe).unwrap().has_ibt_entry());
        pe[0x200..0x204].copy_from_slice(&endbr64);
        assert!(PeImage::parse(&pe).unwrap().has_ibt_entry());
        {
            let image = PeImage::parse(&pe).unwrap();
            let mut loaded = [0; 8192];
            image.materialize(&mut loaded).unwrap();
            assert!(image.has_materialized_ibt_entry(&loaded));
            assert!(!image.has_materialized_ibt_entry(&loaded[..8191]));
            loaded[0x1000] ^= 1;
            assert!(!image.has_materialized_ibt_entry(&loaded));
        }
        pe[0x200 + 3] = 0xfb; // ENDBR32 is not a 64-bit landing pad.
        assert!(!PeImage::parse(&pe).unwrap().has_ibt_entry());
        pe[0x98 + 16..0x98 + 20].copy_from_slice(&0x11feu32.to_le_bytes());
        pe[0x3fe..].copy_from_slice(&endbr64[..2]);
        assert!(!PeImage::parse(&pe).unwrap().has_ibt_entry());
    }

    #[test]
    fn optional_directories_require_a_complete_record_inside_the_header() {
        let mut header = [0u8; 160];
        header[152..156].copy_from_slice(&0x2000u32.to_le_bytes());
        header[156..160].copy_from_slice(&0x0cu32.to_le_bytes());
        assert_eq!(directory::<5>(&header[..112], 5), Ok((0, 0)));
        assert_eq!(
            directory::<5>(&header[..159], 6),
            Err(PeError::InvalidOptionalHeader)
        );
        assert_eq!(directory::<5>(&header, 6), Ok((0x2000, 12)));
    }

    #[test]
    fn rejects_truncated_records_and_out_of_range_section_indices() {
        let pe = relocatable_pe();
        assert!(PeImage::parse(&pe).is_ok());
        for length in 0..pe.len() {
            assert!(PeImage::parse(&pe[..length]).is_err(), "length {length}");
        }
        let image = PeImage::parse(&pe).unwrap();
        assert_eq!(image.section_count(), 2);
        assert_eq!(image.section(2), Err(PeError::InvalidSection));
        assert_eq!(image.section(usize::MAX), Err(PeError::InvalidSection));

        let mut bad = pe;
        bad[0x3c..0x40].copy_from_slice(&u32::MAX.to_le_bytes());
        assert_eq!(PeImage::parse(&bad).err(), Some(PeError::Truncated));
        bad = pe;
        bad[0x94..0x96].copy_from_slice(&u16::MAX.to_le_bytes());
        assert_eq!(PeImage::parse(&bad).err(), Some(PeError::Truncated));
    }

    #[test]
    fn accepts_bounded_x86_64_pe32_plus() {
        let pe = valid_pe();
        let image = PeImage::parse(&pe).unwrap();
        assert_eq!(image.entry_rva(), 0x1000);
        assert_eq!(image.image_size(), 0x2000);
        assert_eq!(
            image.section_data(image.section(0).unwrap()).unwrap().len(),
            0x200
        );
        assert_eq!(
            PeImage::parse_with_limit(&pe, 4096).err(),
            Some(PeError::InvalidImageSize)
        );
        assert!(PeImage::parse_with_limit(&pe, 8192).is_ok());
    }

    #[test]
    fn rejects_writable_code_and_non_executable_entry() {
        let mut writable = valid_pe();
        let characteristics = 0x98 + 240 + 36;
        writable[characteristics..characteristics + 4]
            .copy_from_slice(&(SECTION_READ | SECTION_WRITE | SECTION_EXECUTE).to_le_bytes());
        assert_eq!(
            PeImage::parse(&writable).err(),
            Some(PeError::WritableExecutableSection)
        );
        let mut no_entry = valid_pe();
        no_entry[0xa8..0xac].copy_from_slice(&0x1800u32.to_le_bytes());
        assert_eq!(
            PeImage::parse(&no_entry).err(),
            Some(PeError::EntryPointNotExecutable)
        );
    }

    #[test]
    fn rejects_truncation_and_trailing_file_ranges() {
        assert_eq!(
            PeImage::parse(&valid_pe()[..100]).err(),
            Some(PeError::Truncated)
        );
        let mut outside = valid_pe();
        let raw_size = 0x98 + 240 + 16;
        outside[raw_size..raw_size + 4].copy_from_slice(&0x1000u32.to_le_bytes());
        assert_eq!(
            PeImage::parse(&outside).err(),
            Some(PeError::InvalidSection)
        );
    }

    #[test]
    fn materializes_zero_filled_image_and_wx_plan() {
        let encoded = valid_pe();
        let image = PeImage::parse(&encoded).unwrap();
        let mut loaded = [0xa5; 0x2000];
        let entry = image.materialize(&mut loaded).unwrap();
        assert_eq!(entry, 0x0000_0001_4000_1000);
        assert_eq!(&loaded[..0x200], &encoded[..0x200]);
        assert_eq!(&loaded[0x1000..0x1200], &encoded[0x200..0x400]);
        assert!(loaded[0x1200..].iter().all(|byte| *byte == 0));
        let headers = image.load_region(0).unwrap();
        assert_eq!(
            (headers.pages(), headers.writable(), headers.executable()),
            (1, false, false)
        );
        let code = image.load_region(1).unwrap();
        assert_eq!(
            (code.pages(), code.writable(), code.executable()),
            (1, false, true)
        );
        assert_eq!(
            image.materialize(&mut loaded[..4096]),
            Err(PeError::InvalidDestination)
        );
    }

    #[test]
    fn applies_only_bounded_dir64_relocations() {
        let encoded = relocatable_pe();
        let image = PeImage::parse(&encoded).unwrap();
        assert!(image.has_base_relocations());
        let mut padding_only = encoded;
        padding_only[0x408..0x40a].copy_from_slice(&0u16.to_le_bytes());
        assert!(!PeImage::parse(&padding_only).unwrap().has_base_relocations());
        let mut loaded = [0u8; 0x3000];
        assert_eq!(
            image.materialize_at(&mut loaded, 0x0000_0001_4001_1000),
            Ok(0x0000_0001_4001_2000)
        );
        assert_eq!(
            u64::from_le_bytes(loaded[0x1000..0x1008].try_into().unwrap()),
            0x0000_0001_4001_2234
        );
        for base in [0xffff_e000_0000_0000, 0xffff_e00f_ffff_0000] {
            assert_eq!(image.materialize_at(&mut loaded, base), Ok(base + 0x1000));
            assert_eq!(
                u64::from_le_bytes(loaded[0x1000..0x1008].try_into().unwrap()),
                base + 0x1234
            );
        }
        let fixed_encoded = valid_pe();
        let fixed = PeImage::parse(&fixed_encoded).unwrap();
        assert_eq!(
            fixed.materialize_at(&mut loaded[..0x2000], 0x0000_0001_4001_0000),
            Err(PeError::RelocationsRequired)
        );
    }

    #[test]
    fn allocates_one_contiguous_run_per_load_region() {
        let encoded = valid_pe();
        let image = PeImage::parse(&encoded).unwrap();
        let memory = [MemoryRegion::new(PhysAddr::new(0).unwrap(), 4, MemoryKind::Free).unwrap()];
        let mut allocator = FrameAllocator::new(MemoryMap::new(&memory).unwrap());
        let mut output = [None; MAX_PE_SECTIONS + 1];
        assert_eq!(
            image.allocate_load_regions(&mut allocator, &mut output),
            Ok(2)
        );
        assert_eq!(output[0].unwrap().physical_start().get(), 0);
        assert_eq!(output[1].unwrap().physical_start().get(), 0x1000);
        assert_eq!(
            image.allocate_load_regions(&mut allocator, &mut output[..1]),
            Err(PeAllocationError::OutputTooSmall)
        );
    }
}
