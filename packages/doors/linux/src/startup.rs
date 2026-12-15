//! Hosted startup values and relative layout of x86-64 Linux startup metadata.

use crate::auxiliary::AuxiliaryVector;
use core::ops::Range;

/// Why a caller-supplied hosted startup request was refused.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum HostedStartupError {
    TooManyEntries,
    TooManyBytes,
    ArgumentContainsNul,
    InvalidEnvironmentEntry,
    InvalidCurrentDirectory,
}

/// A bounded, immutable copy of one hosted session's startup data.
///
/// The request owns raw bytes and entry boundaries. It neither inherits host
/// process state nor creates process, filesystem, or mapping authority.
pub struct HostedStartupRequest {
    bytes: [u8; Self::MAX_BYTES],
    entry_offsets: [usize; Self::MAX_ENTRIES + 1],
    argument_count: usize,
    entry_count: usize,
    byte_count: usize,
}

impl HostedStartupRequest {
    /// Combined argument and environment entry limit for the hosted profile.
    pub const MAX_ENTRIES: usize = 32;
    /// Combined byte limit, including the working-directory bytes.
    pub const MAX_BYTES: usize = 4096;

    /// Copies arguments, ordered environment entries, and an absolute directory.
    ///
    /// Arguments can be empty. Environment entries use a nonempty name and
    /// the first '=' as the separator. Values can be empty. All fields exclude
    /// NUL. Other bytes, including those outside UTF-8, are kept verbatim.
    /// The directory is a caller-supplied path label and is never resolved.
    pub fn new(
        arguments: &[&[u8]],
        environment: &[&[u8]],
        current_directory: &[u8],
    ) -> Result<Self, HostedStartupError> {
        let argument_count = arguments.len();
        if argument_count > Self::MAX_ENTRIES
            || environment.len() > Self::MAX_ENTRIES - argument_count
        {
            return Err(HostedStartupError::TooManyEntries);
        }
        let entries = arguments.iter().copied().chain(environment.iter().copied());
        let byte_count = entries
            .clone()
            .try_fold(current_directory.len(), |total, bytes| {
                total.checked_add(bytes.len())
            })
            .filter(|&total| total <= Self::MAX_BYTES)
            .ok_or(HostedStartupError::TooManyBytes)?;

        if arguments.iter().any(|argument| argument.contains(&0)) {
            return Err(HostedStartupError::ArgumentContainsNul);
        }
        if environment.iter().any(|entry| {
            entry.contains(&0) || !matches!(entry.iter().position(|&byte| byte == b'='), Some(1..))
        }) {
            return Err(HostedStartupError::InvalidEnvironmentEntry);
        }
        if current_directory.first() != Some(&b'/') || current_directory.contains(&0) {
            return Err(HostedStartupError::InvalidCurrentDirectory);
        }

        let mut request = Self {
            bytes: [0; Self::MAX_BYTES],
            entry_offsets: [0; Self::MAX_ENTRIES + 1],
            argument_count,
            entry_count: argument_count + environment.len(),
            byte_count,
        };
        let mut offset = 0;
        for (index, entry) in entries.enumerate() {
            let end = offset + entry.len();
            request.bytes[offset..end].copy_from_slice(entry);
            request.entry_offsets[index + 1] = end;
            offset = end;
        }
        request.bytes[offset..byte_count].copy_from_slice(current_directory);
        Ok(request)
    }

    /// Borrows the exact argument bytes in caller order.
    pub fn arguments(&self) -> impl ExactSizeIterator<Item = &[u8]> + '_ {
        self.entries(0, self.argument_count)
    }

    /// Borrows the exact environment entries, including repeated names.
    pub fn environment(&self) -> impl ExactSizeIterator<Item = &[u8]> + '_ {
        self.entries(self.argument_count, self.entry_count)
    }

    /// Borrows the caller-supplied directory path bytes.
    pub fn current_directory(&self) -> &[u8] {
        &self.bytes[self.entry_offsets[self.entry_count]..self.byte_count]
    }

    /// Plans only the argument and environment slots using the stored counts.
    pub fn argument_table(&self, window: &[u8], start: usize) -> Option<StartupArgumentTable> {
        StartupArgumentTable::in_slice(
            window,
            start,
            self.argument_count,
            self.entry_count - self.argument_count,
        )
    }

    fn entries(&self, start: usize, end: usize) -> impl ExactSizeIterator<Item = &[u8]> + '_ {
        self.entry_offsets[start..=end]
            .windows(2)
            .map(|offsets| &self.bytes[offsets[0]..offsets[1]])
    }
}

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

/// Why a local copy between two planned startup metadata extents was refused.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum StartupMetadataCopyError {
    LayoutMismatch,
    ShortWindow,
    OverlappingExtents,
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

    /// Copies previously supplied bytes between two extents in one local slice.
    ///
    /// Both layouts must have the same argument and environment slot counts
    /// and auxiliary byte length. The full extents must fit and be disjoint.
    /// Every refusal leaves the slice unchanged. The bytes are opaque; this
    /// does not generate or validate pointers, strings, or auxiliary values.
    pub fn copy_within(
        &self,
        window: &mut [u8],
        destination: &Self,
    ) -> Result<(), StartupMetadataCopyError> {
        let source = self.extent();
        let target = destination.extent();
        if source.end > window.len() || target.end > window.len() {
            return Err(StartupMetadataCopyError::ShortWindow);
        }
        if self.arguments.argv().len() != destination.arguments.argv().len()
            || self.arguments.envp().len() != destination.arguments.envp().len()
            || self.auxiliary().len() != destination.auxiliary().len()
        {
            return Err(StartupMetadataCopyError::LayoutMismatch);
        }
        if source.start < target.end && target.start < source.end {
            return Err(StartupMetadataCopyError::OverlappingExtents);
        }

        window.copy_within(source, target.start);
        Ok(())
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

#[cfg(test)]
mod hosted_request_tests {
    use super::*;

    #[test]
    fn preserves_linux_bytes_and_plans_the_existing_table() {
        let arguments: &[&[u8]] = &[b"tool", b"", b"\xff"];
        let environment: &[&[u8]] = &[b"LANG=", b"\xfe=x=y", b"LANG=C"];
        let directory = b"/work/\xfd/../fixture";
        let request = HostedStartupRequest::new(arguments, environment, directory).unwrap();

        assert!(request.arguments().eq(arguments.iter().copied()));
        assert!(request.environment().eq(environment.iter().copied()));
        assert_eq!(request.current_directory(), directory);
        let window = [0x5a; 72];
        let table = request.argument_table(&window, 0).unwrap();
        assert_eq!(table.argv(), 8..32);
        assert_eq!(table.envp(), 40..64);
        assert_eq!(table.prefix(), 0..72);
        assert_eq!(request.argument_table(&window[..71], 0), None);
        assert_eq!(window, [0x5a; 72]);

        let empty = HostedStartupRequest::new(&[], &[], b"/").unwrap();
        assert_eq!(empty.arguments().len(), 0);
        assert_eq!(empty.environment().len(), 0);
        assert_eq!(empty.argument_table(&window, 0).unwrap().prefix(), 0..24);
    }

    #[test]
    fn rejects_malformed_fields_without_normalizing() {
        assert!(matches!(
            HostedStartupRequest::new(&[b"a\0b"], &[], b"/"),
            Err(HostedStartupError::ArgumentContainsNul)
        ));
        for entry in [&b"NO_EQUALS"[..], b"=value", b"KEY=\0"] {
            assert!(matches!(
                HostedStartupRequest::new(&[], &[entry], b"/"),
                Err(HostedStartupError::InvalidEnvironmentEntry)
            ));
        }
        for directory in [&b""[..], b"relative/work", b"/work/\0"] {
            assert!(matches!(
                HostedStartupRequest::new(&[], &[], directory),
                Err(HostedStartupError::InvalidCurrentDirectory)
            ));
        }
    }

    #[test]
    fn enforces_combined_entry_and_byte_limits() {
        let argument = [b'x'; HostedStartupRequest::MAX_BYTES - 1];
        let at_byte_limit = HostedStartupRequest::new(&[&argument], &[], b"/").unwrap();
        assert_eq!(at_byte_limit.arguments().next(), Some(argument.as_slice()));
        assert!(matches!(
            HostedStartupRequest::new(&[&argument], &[b"A="], b"/"),
            Err(HostedStartupError::TooManyBytes)
        ));

        let arguments = [&b""[..]; HostedStartupRequest::MAX_ENTRIES - 1];
        let at_entry_limit = HostedStartupRequest::new(&arguments, &[b"A="], b"/").unwrap();
        assert_eq!(at_entry_limit.arguments().len(), arguments.len());
        assert_eq!(at_entry_limit.environment().len(), 1);
        assert!(matches!(
            HostedStartupRequest::new(&arguments, &[b"A=", b"B="], b"/"),
            Err(HostedStartupError::TooManyEntries)
        ));
    }

    #[test]
    fn independent_sessions_own_all_caller_supplied_fields() {
        let first = {
            let mut argument = *b"first";
            let mut environment = *b"MODE=one";
            let mut directory = *b"/one";
            let snapshot =
                HostedStartupRequest::new(&[&argument], &[&environment], &directory).unwrap();

            argument.fill(b'?');
            environment.fill(b'?');
            directory.fill(b'?');
            assert_eq!(snapshot.arguments().next(), Some(&b"first"[..]));
            assert_eq!(snapshot.environment().next(), Some(&b"MODE=one"[..]));
            assert_eq!(snapshot.current_directory(), b"/one");
            snapshot
        };
        let second = HostedStartupRequest::new(&[b"second"], &[b"MODE=two"], b"/two").unwrap();

        assert_eq!(first.arguments().next(), Some(&b"first"[..]));
        assert_eq!(second.arguments().next(), Some(&b"second"[..]));
        assert_eq!(first.environment().next(), Some(&b"MODE=one"[..]));
        assert_eq!(second.environment().next(), Some(&b"MODE=two"[..]));
        assert_eq!(first.current_directory(), b"/one");
        assert_eq!(second.current_directory(), b"/two");
    }
}

#[cfg(test)]
mod hosted_metadata_copy_tests {
    use super::*;
    use crate::auxiliary::AuxiliaryEntry;

    #[test]
    fn refuses_reversed_overlap_and_both_short_extents_without_changes() {
        let auxiliary = AuxiliaryVector::new(&[AuxiliaryEntry::Null]).unwrap();
        let mut window = [0x91; 104];
        let first = StartupMetadataLayout::in_slice(&window, 0, 0, 0, &auxiliary).unwrap();
        let overlapping = StartupMetadataLayout::in_slice(&window, 16, 0, 0, &auxiliary).unwrap();
        let last = StartupMetadataLayout::in_slice(&window, 64, 0, 0, &auxiliary).unwrap();
        let original = window;

        for (source, target) in [(first, overlapping), (overlapping, first), (first, first)] {
            assert_eq!(
                source.copy_within(&mut window, &target),
                Err(StartupMetadataCopyError::OverlappingExtents)
            );
            assert!(window == original);
        }
        for (source, target) in [(first, last), (last, first)] {
            assert_eq!(
                source.copy_within(&mut window[..103], &target),
                Err(StartupMetadataCopyError::ShortWindow)
            );
            assert!(window == original);
        }
    }

    #[test]
    fn equal_extents_with_different_slot_counts_are_refused() {
        let auxiliary = AuxiliaryVector::new(&[AuxiliaryEntry::Null]).unwrap();
        let mut window = [0x6d; 96];
        let argument = StartupMetadataLayout::in_slice(&window, 0, 1, 0, &auxiliary).unwrap();
        let environment = StartupMetadataLayout::in_slice(&window, 48, 0, 1, &auxiliary).unwrap();

        assert_eq!(argument.extent().len(), environment.extent().len());
        assert_eq!(
            argument.copy_within(&mut window, &environment),
            Err(StartupMetadataCopyError::LayoutMismatch)
        );
        assert!(window == [0x6d; 96]);
    }

    #[test]
    fn adjacent_exact_extents_round_trip_without_touching_the_guard() {
        let auxiliary = AuxiliaryVector::new(&[AuxiliaryEntry::Null]).unwrap();
        let mut window = [0x53; 100];
        let first = StartupMetadataLayout::in_slice(&window, 0, 1, 0, &auxiliary).unwrap();
        let last = StartupMetadataLayout::in_slice(&window, 48, 1, 0, &auxiliary).unwrap();
        for (index, byte) in window[first.extent()].iter_mut().enumerate() {
            *byte = 0xff - index as u8;
        }
        let original = window;
        first.copy_within(&mut window[..96], &last).unwrap();
        assert!(first.view(&window) == last.view(&window));
        window[first.extent()].fill(0);
        last.copy_within(&mut window[..96], &first).unwrap();
        assert!(first.view(&window) == first.view(&original));
        assert!(last.view(&window) == first.view(&original));
        assert!(window[96..] == original[96..]);
    }
}
