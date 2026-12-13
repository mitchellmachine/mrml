//! Page associations for the specific file-backed bytes certified by the
//! checked PE inspector. The inspection view leaves other bytes unclassified.

use core::ops::Range;
use mrml_kernel::{PAGE_SIZE, PeError};

use super::{
    ConsoleImportBinding, ConsolePeError, ConsolePePlan, IMPORT_COUNT, MAX_CONSOLE_PE_BYTES,
    TABLE_BYTES, THUNK_BYTES,
};

const PAGE_BYTES: u32 = PAGE_SIZE as u32;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ConsoleSectionIntent {
    ReadOnly,
    ReadExecute,
    ReadWrite,
}

#[derive(Debug, Eq, PartialEq)]
pub struct ConsolePageSpan {
    pub page_rva: u32,
    pub file_backed_rva: Range<u32>,
    pub section_intent: ConsoleSectionIntent,
}

#[derive(Debug, Eq, PartialEq)]
pub struct ConsoleImportPage {
    pub binding: ConsoleImportBinding,
    pub span: ConsolePageSpan,
}

/// The entry-byte and IAT references of an already inspected image.
/// Each span covers only the cited file-backed bytes. Unlisted bytes
/// and pages have no classification in this reference.
#[derive(Debug, Eq, PartialEq)]
pub struct ConsolePePageReferences {
    pub entry: ConsolePageSpan,
    pub file_backed_iat: Range<u32>,
    pub imports: [ConsoleImportPage; IMPORT_COUNT],
}

impl ConsolePePlan<'_> {
    pub fn page_references(&self) -> Result<ConsolePePageReferences, ConsolePeError> {
        let image_size = self.image_size();
        if image_size == 0
            || image_size > MAX_CONSOLE_PE_BYTES
            || !image_size.is_multiple_of(PAGE_BYTES)
        {
            return Err(PeError::InvalidImageSize.into());
        }
        // The checked inspection requires a logical, file-backed RX entry
        // byte. The import plan validated the full read-only IAT extent.
        let entry = span(
            self.entry_rva(),
            1,
            image_size,
            ConsoleSectionIntent::ReadExecute,
        )?;
        let file_backed_iat = bounded_span(self.iat_rva, TABLE_BYTES, image_size)?;
        let import_page = |binding: ConsoleImportBinding| -> Result<_, PeError> {
            let span = span(
                binding.iat_rva,
                THUNK_BYTES,
                image_size,
                ConsoleSectionIntent::ReadOnly,
            )?;
            if span.file_backed_rva.start < file_backed_iat.start
                || span.file_backed_rva.end > file_backed_iat.end - THUNK_BYTES
            {
                return Err(PeError::InvalidSection);
            }
            Ok(ConsoleImportPage { binding, span })
        };
        let [stdout, write, exit] = self.bindings;
        let imports = [
            import_page(stdout)?,
            import_page(write)?,
            import_page(exit)?,
        ];
        Ok(ConsolePePageReferences {
            entry,
            file_backed_iat,
            imports,
        })
    }
}

fn bounded_span(rva: u32, size: u32, image_size: u32) -> Result<Range<u32>, PeError> {
    let end = rva
        .checked_add(size)
        .filter(|end| size != 0 && *end <= image_size)
        .ok_or(PeError::InvalidSection)?;
    Ok(rva..end)
}

fn span(
    rva: u32,
    size: u32,
    image_size: u32,
    section_intent: ConsoleSectionIntent,
) -> Result<ConsolePageSpan, PeError> {
    let file_backed_rva = bounded_span(rva, size, image_size)?;
    let page_rva = rva - rva % PAGE_BYTES;
    page_rva
        .checked_add(PAGE_BYTES)
        .filter(|end| file_backed_rva.end <= *end && *end <= image_size)
        .ok_or(PeError::InvalidSection)?;
    Ok(ConsolePageSpan {
        page_rva,
        file_backed_rva,
        section_intent,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn refuses_empty_overflowing_out_of_image_and_cross_page_spans() {
        let intent = ConsoleSectionIntent::ReadOnly;
        for (rva, size) in [
            (0, 0),
            (u32::MAX - 3, 8),
            (PAGE_BYTES - 4, 8),
            (2 * PAGE_BYTES, 8),
        ] {
            assert_eq!(
                span(rva, size, 2 * PAGE_BYTES, intent),
                Err(PeError::InvalidSection)
            );
        }
    }
}
