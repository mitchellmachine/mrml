//! Relative layout of the argument and environment prefix at x86-64 Linux entry.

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
