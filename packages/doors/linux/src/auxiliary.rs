//! Bounded scalar entries for a modeled x86-64 Linux auxiliary vector.

use core::num::{NonZeroU16, NonZeroU32};

/// Supported values for a synthetic startup description.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AuxiliaryEntry {
    /// `AT_PAGESZ` for a profile with 4096-byte pages.
    PageSize4KiB,
    /// `AT_CLKTCK` expressed as a positive count per second.
    ClockTicksPerSecond(NonZeroU32),
    /// AT_PHENT in bytes, for an ordinary x86-64 ELF64 program header.
    ProgramHeaderEntryWidth(u16),
    /// AT_PHNUM as an ordinary positive program-header count.
    ProgramHeaderCount(NonZeroU16),
    /// `AT_NULL`, which terminates the vector.
    Null,
}

/// A borrowed sequence of scalar entries ending in an explicit `AT_NULL`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct AuxiliaryVector<'a> {
    entries: &'a [AuxiliaryEntry],
}

impl<'a> AuxiliaryVector<'a> {
    /// At most one entry of each supported kind, followed by the terminator.
    pub const MAX_ENTRIES: usize = 5;
    /// Each ABI entry occupies two eight-byte words.
    pub const ENTRY_BYTES: usize = 16;

    /// Checks the scalar subset and preserves the caller's entry order.
    /// The optional width and count must appear together and come from
    /// metadata the loader has already validated.
    pub const fn new(entries: &'a [AuxiliaryEntry]) -> Option<Self> {
        if entries.len() > Self::MAX_ENTRIES {
            return None;
        }
        let [payload @ .., AuxiliaryEntry::Null] = entries else {
            return None;
        };

        let mut page_size = false;
        let mut clock_ticks = false;
        let mut program_header_width = false;
        let mut program_header_count = false;
        let mut index = 0;
        while index < payload.len() {
            match payload[index] {
                AuxiliaryEntry::PageSize4KiB if !page_size => page_size = true,
                AuxiliaryEntry::ClockTicksPerSecond(_) if !clock_ticks => clock_ticks = true,
                AuxiliaryEntry::ProgramHeaderEntryWidth(56) if !program_header_width => {
                    program_header_width = true;
                }
                AuxiliaryEntry::ProgramHeaderCount(count)
                    if !program_header_count && count.get() != u16::MAX =>
                {
                    program_header_count = true;
                }
                _ => return None,
            }
            index += 1;
        }
        if program_header_width != program_header_count {
            return None;
        }
        Some(Self { entries })
    }

    /// Entries in their supplied order, including the terminator.
    pub const fn entries(&self) -> &'a [AuxiliaryEntry] {
        self.entries
    }

    /// Byte span the entries would occupy in the ABI, including `AT_NULL`.
    pub const fn byte_len(&self) -> usize {
        self.entries.len() * Self::ENTRY_BYTES
    }
}
