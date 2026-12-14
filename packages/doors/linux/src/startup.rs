//! Relative layout of x86-64 Linux startup metadata.

use crate::auxiliary::AuxiliaryVector;
use core::ops::Range;

/// Byte offsets for the count, argument slots, and environment slots.
/// The prefix includes both terminating words. It ends where a later owner
/// would begin the auxiliary vector.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct StartupArgumentTable {
    start: usize,
    argv_null: usize,
    envp_null: usize,
}

impl StartupArgumentTable {
    /// The required alignment of the argument count at process entry.
    pub const ENTRY_ALIGNMENT: usize = 16;
    /// The width of each count, slot, or terminating word.
    pub const WORD_BYTES: usize = 8;

    /// Describes a prefix in a caller-owned slice without reading its bytes.
    ///
    /// Offset zero denotes a logically aligned origin. The eventual owner
    /// must check actual entry alignment separately. The slice length bounds
    /// both counts. Argument strings and auxiliary entries are outside the
    /// prefix.
    pub const fn in_slice(window: &[u8], start: usize, argc: usize, envc: usize) -> Option<Self> {
        if start > window.len() || start % Self::ENTRY_ALIGNMENT != 0 {
            return None;
        }

        let available_words = (window.len() - start) / Self::WORD_BYTES;
        // Reserve one count word and one terminating word per table before
        // using the remaining space to bound the caller's counts.
        if available_words < 3 || argc > available_words - 3 || envc > available_words - 3 - argc {
            return None;
        }

        // The validated word counts fit entirely in the remaining slice.
        let argv_null = start + (1 + argc) * Self::WORD_BYTES;
        let envp_null = argv_null + (1 + envc) * Self::WORD_BYTES;
        Some(Self {
            start,
            argv_null,
            envp_null,
        })
    }

    /// The entire prefix. Its first word stores the argument count.
    pub const fn prefix(&self) -> Range<usize> {
        self.start..self.envp_null + Self::WORD_BYTES
    }

    /// Argument slots. The exclusive end is the offset of their null word.
    pub const fn argv(&self) -> Range<usize> {
        self.start + Self::WORD_BYTES..self.argv_null
    }

    /// Environment slots. The exclusive end is the offset of their null word.
    pub const fn envp(&self) -> Range<usize> {
        self.argv_null + Self::WORD_BYTES..self.envp_null
    }
}

/// Consecutive x86-64 Linux argument tables and modeled auxiliary entries.
/// All ranges use slice-relative byte offsets and an exclusive end.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct StartupMetadataLayout {
    arguments: StartupArgumentTable,
    end: usize,
}

impl StartupMetadataLayout {
    /// Describes both blocks within the length of one caller-owned slice.
    ///
    /// Offset zero denotes a logically aligned origin. The count word at
    /// `start` requires 16-byte alignment. The auxiliary vector begins
    /// immediately after the environment terminator on an eight-byte
    /// boundary. The caller checks actual entry alignment separately.
    pub const fn in_slice(
        window: &[u8],
        start: usize,
        argc: usize,
        envc: usize,
        auxiliary: &AuxiliaryVector<'_>,
    ) -> Option<Self> {
        let Some(arguments) = StartupArgumentTable::in_slice(window, start, argc, envc) else {
            return None;
        };
        let Some(end) = arguments.prefix().end.checked_add(auxiliary.byte_len()) else {
            return None;
        };
        if end > window.len() {
            return None;
        }
        Some(Self { arguments, end })
    }

    /// The argument and environment layout, including their terminators.
    pub const fn arguments(&self) -> StartupArgumentTable {
        self.arguments
    }

    /// The auxiliary extent, including the final `AT_NULL` entry.
    pub const fn auxiliary(&self) -> Range<usize> {
        self.arguments.prefix().end..self.end
    }

    /// Both blocks, starting at the count word and ending after `AT_NULL`.
    pub const fn extent(&self) -> Range<usize> {
        self.arguments.prefix().start..self.end
    }

    /// Borrows the argument prefix and auxiliary block, in that order.
    ///
    /// The caller supplies the same coordinate window used for the layout.
    /// A slice too short for either block returns `None`. The returned bytes
    /// include the planned terminator words. This checks the ranges only.
    pub const fn view<'a>(&self, window: &'a [u8]) -> Option<(&'a [u8], &'a [u8])> {
        let prefix = self.arguments.prefix();
        let Some((through_auxiliary, _)) = window.split_at_checked(self.end) else {
            return None;
        };
        let Some((_, blocks)) = through_auxiliary.split_at_checked(prefix.start) else {
            return None;
        };
        blocks.split_at_checked(prefix.end - prefix.start)
    }
}
