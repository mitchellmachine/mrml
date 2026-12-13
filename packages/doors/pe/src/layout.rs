use core::ops::Range;
use mrml_kernel::{MAX_PE_SECTIONS, PAGE_SIZE, PeError, PeFileInspection};

use super::{ConsolePePlan, ConsoleSectionIntent};

const PAGE_BYTES: u32 = PAGE_SIZE as u32;
// One header span and at most a backed prefix and zero-fill tail per section.
const MAX_COVERED_SPANS: usize = 1 + 2 * MAX_PE_SECTIONS;

#[derive(Debug, Eq, PartialEq)]
pub struct ConsoleSectionLayout {
    pub logical_rva: Range<u32>,
    pub raw_file: Range<u32>,
    pub file_backed_rva: Range<u32>,
    pub zero_fill_rva: Range<u32>,
    pub intent: ConsoleSectionIntent,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ConsoleCoverageKind {
    FileBacked,
    ZeroFill,
    Unclassified,
}

#[derive(Debug, Eq, PartialEq)]
pub struct ConsolePageCoverageSpan {
    pub rva: Range<u32>,
    pub kind: ConsoleCoverageKind,
}

/// Access intent of the declared extents that touch an image-relative page.
/// This describes file metadata, with no final mapping permissions.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ConsolePageIntent {
    Unclassified,
    Uniform(ConsoleSectionIntent),
    Conflicting,
}

impl ConsolePageIntent {
    fn include(self, intent: ConsoleSectionIntent) -> Self {
        match self {
            Self::Unclassified => Self::Uniform(intent),
            Self::Uniform(previous) if previous == intent => self,
            _ => Self::Conflicting,
        }
    }
}

/// A bounded description borrowing the checked image. The ranges refer to
/// the input file or to RVAs within SizeOfImage.
pub struct ConsolePeLayout<'view, 'image> {
    image: &'view PeFileInspection<'image>,
}

impl<'a> ConsolePePlan<'a> {
    pub const fn layout(&self) -> ConsolePeLayout<'_, 'a> {
        ConsolePeLayout { image: &self.image }
    }
}

impl ConsolePeLayout<'_, '_> {
    /// The file offsets for the declared headers equal these RVAs.
    pub fn header_file_backed_rva(&self) -> Range<u32> {
        0..self.image.headers_size()
    }

    pub fn sections(
        &self,
    ) -> impl ExactSizeIterator<Item = Result<ConsoleSectionLayout, PeError>> + '_ {
        (0..self.image.section_count()).map(|index| {
            let checked = self.image.section(index)?;
            let section = checked.section;
            let start = section.virtual_address();
            // The parser checked both file and RVA ends, including the larger
            // of logical and raw size. The backed prefix is bounded by both.
            let logical_end = start + checked.logical_size;
            let backed_end = start + checked.logical_size.min(section.file_size());
            let raw_start = section.file_offset();
            let intent = if section.executable() {
                ConsoleSectionIntent::ReadExecute
            } else if section.writable() {
                ConsoleSectionIntent::ReadWrite
            } else {
                ConsoleSectionIntent::ReadOnly
            };
            Ok(ConsoleSectionLayout {
                logical_rva: start..logical_end,
                raw_file: raw_start..raw_start + section.file_size(),
                file_backed_rva: start..backed_end,
                zero_fill_rva: backed_end..logical_end,
                intent,
            })
        })
    }

    /// Reports intent from covered bytes only. A hole inside an otherwise
    /// covered page still falls outside the header and section ranges.
    pub fn page_intent(&self, page_rva: u32) -> Result<ConsolePageIntent, PeError> {
        let page = self.checked_page(page_rva)?;
        let touches = |range: Range<u32>| {
            !range.is_empty() && range.start < page.end && page.start < range.end
        };
        let mut intent = ConsolePageIntent::Unclassified;
        if touches(self.header_file_backed_rva()) {
            intent = intent.include(ConsoleSectionIntent::ReadOnly);
        }
        for section in self.sections() {
            let section = section?;
            if touches(section.logical_rva) {
                intent = intent.include(section.intent);
            }
        }
        Ok(intent)
    }

    /// Partitions one aligned page into ascending, half-open RVA spans.
    /// Coverage excludes raw padding and describes neither access intent nor
    /// final page permissions. Overlap is refused before any span is returned.
    pub fn page_coverage(
        &self,
        page_rva: u32,
    ) -> Result<impl Iterator<Item = ConsolePageCoverageSpan>, PeError> {
        let page = self.checked_page(page_rva)?;
        let mut spans = [const {
            ConsolePageCoverageSpan {
                rva: 0..0,
                kind: ConsoleCoverageKind::Unclassified,
            }
        }; MAX_COVERED_SPANS];
        let mut count = 0;
        let mut include = |range: Range<u32>, kind| {
            let rva = range.start.max(page.start)..range.end.min(page.end);
            if !rva.is_empty() {
                *spans.get_mut(count).ok_or(PeError::InvalidSection)? =
                    ConsolePageCoverageSpan { rva, kind };
                count += 1;
            }
            Ok::<(), PeError>(())
        };
        include(
            self.header_file_backed_rva(),
            ConsoleCoverageKind::FileBacked,
        )?;
        for section in self.sections() {
            let section = section?;
            include(section.file_backed_rva, ConsoleCoverageKind::FileBacked)?;
            include(section.zero_fill_rva, ConsoleCoverageKind::ZeroFill)?;
        }
        order_spans(&mut spans[..count])?;

        let mut spans = spans.into_iter().take(count).peekable();
        let mut cursor = page.start;
        Ok(core::iter::from_fn(move || {
            let next = spans.peek().map_or(page.end, |span| span.rva.start);
            if cursor < next {
                let gap = ConsolePageCoverageSpan {
                    rva: cursor..next,
                    kind: ConsoleCoverageKind::Unclassified,
                };
                cursor = next;
                return Some(gap);
            }
            let span = spans.next()?;
            cursor = span.rva.end;
            Some(span)
        }))
    }

    fn checked_page(&self, page_rva: u32) -> Result<Range<u32>, PeError> {
        let end = page_rva
            .checked_add(PAGE_BYTES)
            .filter(|end| page_rva.is_multiple_of(PAGE_BYTES) && *end <= self.image.image_size())
            .ok_or(PeError::InvalidSection)?;
        Ok(page_rva..end)
    }
}

fn order_spans(spans: &mut [ConsolePageCoverageSpan]) -> Result<(), PeError> {
    spans.sort_unstable_by_key(|span| span.rva.start);
    if spans
        .windows(2)
        .any(|pair| pair[0].rva.end > pair[1].rva.start)
    {
        return Err(PeError::OverlappingSections);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::{ConsolePageIntent::*, ConsoleSectionIntent::*, *};

    #[test]
    fn disagreeing_intents_never_form_a_combined_permission() {
        let read = Unclassified.include(ReadOnly);
        assert_eq!(read.include(ReadOnly), Uniform(ReadOnly));
        assert_eq!(read.include(ReadWrite), Conflicting);
        let mixed = Uniform(ReadExecute).include(ReadWrite);
        assert_eq!(mixed, Conflicting);
        assert_eq!(mixed.include(ReadOnly), Conflicting);
    }

    #[test]
    fn orders_touching_spans_and_rejects_overlap_before_partitioning() {
        let mut spans = [
            ConsolePageCoverageSpan {
                rva: 8..16,
                kind: ConsoleCoverageKind::ZeroFill,
            },
            ConsolePageCoverageSpan {
                rva: 0..8,
                kind: ConsoleCoverageKind::FileBacked,
            },
        ];
        order_spans(&mut spans).unwrap();
        assert_eq!(spans[0].rva, 0..8);
        assert_eq!(spans[1].rva, 8..16);
        spans[0].rva.end = 9;
        assert_eq!(order_spans(&mut spans), Err(PeError::OverlappingSections));
    }
}
