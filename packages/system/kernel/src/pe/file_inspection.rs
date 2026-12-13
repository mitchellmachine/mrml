use core::ops::Range;

use super::{PeError, PeImage, overlaps, split_u32_pair, walk_relocations};

const COFF_DLL: u16 = 0x2000;

/// An inert view of a checked PE32+ file, including its directory records.
/// It exposes neither a loadable image nor any mapping or relocation writes.
pub struct PeFileInspection<'a> {
    image: PeImage<'a>,
    characteristics: u16,
    subsystem: u16,
    directories: &'a [[u8; 8]],
}

impl<'a> PeFileInspection<'a> {
    pub fn parse(encoded: &'a [u8], maximum_image_bytes: u32) -> Result<Self, PeError> {
        let (image, (characteristics, subsystem, directories)) = PeImage::parse_structure(
            encoded,
            maximum_image_bytes,
            |optional, count, characteristics, _| {
                let subsystem = u16::from_le_bytes(optional[68..70].try_into().unwrap());
                let directories = optional[112..]
                    .as_chunks::<8>()
                    .0
                    .get(..count as usize)
                    .ok_or(PeError::InvalidOptionalHeader)?;
                Ok((characteristics, subsystem, directories))
            },
        )?;
        if !image.has_file_backed_rx_entry()? {
            return Err(PeError::EntryPointNotExecutable);
        }
        Ok(Self {
            image,
            characteristics,
            subsystem,
            directories,
        })
    }

    pub const fn is_dll(&self) -> bool {
        self.characteristics & COFF_DLL != 0
    }

    pub const fn subsystem(&self) -> u16 {
        self.subsystem
    }

    /// Directory address and size as recorded in the file. Callers choose
    /// which directories to consume and validate each selected region.
    pub fn data_directories(&self) -> impl ExactSizeIterator<Item = (u32, u32)> + '_ {
        self.directories.iter().map(split_u32_pair)
    }

    pub const fn entry_rva(&self) -> u32 {
        self.image.entry_rva()
    }

    pub const fn image_size(&self) -> u32 {
        self.image.image_size()
    }

    pub fn read_only_data(&self, rva: u32, size: u32) -> Result<&'a [u8], PeError> {
        self.read_only_tail(rva)?
            .get(..size as usize)
            .ok_or(PeError::InvalidSection)
    }

    /// Returns the readable, file-backed logical tail of one R-only section.
    /// Alignment padding, virtual zero-fill and executable data are excluded.
    pub fn read_only_tail(&self, rva: u32) -> Result<&'a [u8], PeError> {
        for (index, record) in self.image.sections.iter().enumerate() {
            let section = self.image.section(index)?;
            if !section.readable() || section.writable() || section.executable() {
                continue;
            }
            let logical_bytes = u32::from_le_bytes(record[8..12].try_into().unwrap());
            let backed_bytes = logical_bytes.min(section.file_size());
            if let Some(offset) = rva.checked_sub(section.virtual_address())
                && offset < backed_bytes
            {
                return self
                    .image
                    .section_data(section)?
                    .get(offset as usize..backed_bytes as usize)
                    .ok_or(PeError::InvalidSection);
            }
        }
        Err(PeError::InvalidSection)
    }

    /// Reports whether a base relocation would write within the given RVA range.
    pub fn relocations_overlap(&self, range: Range<u32>) -> Result<bool, PeError> {
        if range.is_empty() || self.image.relocation_size == 0 {
            return Ok(false);
        }
        let relocs = self
            .image
            .rva_file_data(self.image.relocation_rva, self.image.relocation_size)?;
        let mut overlap = false;
        walk_relocations(relocs, self.image.image_size(), |rva, kind| {
            // The walker bounds the complete eight-byte DIR64 target.
            overlap |= kind == 10 && overlaps(rva, rva + 8, range.start, range.end);
            Ok(())
        })?;
        Ok(overlap)
    }
}
