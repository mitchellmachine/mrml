use core::ops::Range;

use super::{PeError, PeImage, PeSection, overlaps, split_u32_pair, walk_relocations};

const COFF_DLL: u16 = 0x2000;

/// Checked section metadata from a file inspection.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PeFileSection {
    /// The RVA, raw file extent, and declared access flags. Its virtual size
    /// is the larger of the declared logical size and raw size.
    pub section: PeSection,
    /// The declared VirtualSize, before accounting for raw alignment padding.
    pub logical_size: u32,
}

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

    /// The checked file-backed header extent starts at file offset and RVA zero.
    pub const fn headers_size(&self) -> u32 {
        self.image.headers_size()
    }

    pub const fn section_count(&self) -> usize {
        self.image.section_count()
    }

    /// Reads metadata for one section already checked by the PE parser.
    pub fn section(&self, index: usize) -> Result<PeFileSection, PeError> {
        let section = self.image.section(index)?;
        let record = &self.image.sections[index];
        let logical_size = u32::from_le_bytes(record[8..12].try_into().unwrap());
        Ok(PeFileSection {
            section,
            logical_size,
        })
    }

    pub fn read_only_data(&self, rva: u32, size: u32) -> Result<&'a [u8], PeError> {
        self.read_only_tail(rva)?
            .get(..size as usize)
            .ok_or(PeError::InvalidSection)
    }

    /// Returns the readable, file-backed logical tail of one R-only section.
    /// Alignment padding, virtual zero-fill and executable data are excluded.
    pub fn read_only_tail(&self, rva: u32) -> Result<&'a [u8], PeError> {
        for index in 0..self.section_count() {
            let PeFileSection {
                section,
                logical_size,
            } = self.section(index)?;
            if !section.readable() || section.writable() || section.executable() {
                continue;
            }
            let backed_bytes = logical_size.min(section.file_size());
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

#[cfg(test)]
mod tests {
    use super::super::tests::valid_pe;
    use super::*;

    #[test]
    fn exposes_checked_headers_and_distinct_logical_and_raw_section_sizes() {
        let bytes = valid_pe();
        let inspected = PeFileInspection::parse(&bytes, 0x2000).unwrap();
        assert_eq!(inspected.headers_size(), 0x200);
        assert_eq!(inspected.section_count(), 1);
        let checked = inspected.section(0).unwrap();
        assert_eq!(checked.logical_size, 0x20);
        assert_eq!(checked.section.virtual_address(), 0x1000);
        assert_eq!(checked.section.virtual_size(), 0x200);
        assert_eq!(checked.section.file_offset(), 0x200);
        assert_eq!(checked.section.file_size(), 0x200);
        assert!(checked.section.readable());
        assert!(!checked.section.writable());
        assert!(checked.section.executable());
        assert_eq!(inspected.section(1), Err(PeError::InvalidSection));
    }
}
