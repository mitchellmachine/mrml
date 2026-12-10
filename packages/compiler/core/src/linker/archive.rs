//! Bounded archive decoding. Object selection and relocation remain in the linker.

use super::{LinkerError, MAX_ARCHIVE_MEMBERS, MAX_ARCHIVE_SYMBOLS, validate_symbol};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ArchiveMember<'a> {
    pub name: &'a str,
    pub bytes: &'a [u8],
    /// Thin archives name an external file instead of storing its bytes.
    pub external: bool,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ArchiveSymbol<'a> {
    pub symbol: &'a str,
    pub member_index: usize,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ArchiveMembers<'a> {
    members: [ArchiveMember<'a>; MAX_ARCHIVE_MEMBERS],
    member_offsets: [usize; MAX_ARCHIVE_MEMBERS],
    length: usize,
    symbols: [ArchiveSymbol<'a>; MAX_ARCHIVE_SYMBOLS],
    symbol_length: usize,
    has_symbol_index: bool,
}

impl<'a> ArchiveMembers<'a> {
    pub fn members(&self) -> &[ArchiveMember<'a>] {
        &self.members[..self.length]
    }

    pub fn symbols(&self) -> &[ArchiveSymbol<'a>] {
        &self.symbols[..self.symbol_length]
    }

    pub fn has_symbol_index(&self) -> bool {
        self.has_symbol_index
    }

    pub fn member_for_symbol(&self, symbol: &str) -> Option<&ArchiveMember<'a>> {
        self.symbols().iter().find_map(|entry| {
            (entry.symbol == symbol)
                .then(|| self.members.get(entry.member_index))
                .flatten()
        })
    }
}

/// Decodes ordinary Unix `ar`, GNU long-name, and BSD extended-name members.
/// Archive symbol indexes are metadata and are skipped; member selection remains
/// a separate linker pass.
pub fn decode_unix_archive(archive: &[u8]) -> Result<ArchiveMembers<'_>, LinkerError> {
    let thin = archive.get(..8) == Some(b"!<thin>\n");
    if !thin && archive.get(..8) != Some(b"!<arch>\n") {
        return Err(LinkerError::InvalidArchive);
    }
    let empty = ArchiveMember {
        name: "",
        bytes: &archive[0..0],
        external: false,
    };
    let empty_symbol = ArchiveSymbol {
        symbol: "",
        member_index: 0,
    };
    let mut decoded = ArchiveMembers {
        members: [empty; MAX_ARCHIVE_MEMBERS],
        member_offsets: [0; MAX_ARCHIVE_MEMBERS],
        length: 0,
        symbols: [empty_symbol; MAX_ARCHIVE_SYMBOLS],
        symbol_length: 0,
        has_symbol_index: false,
    };
    let mut string_table = None;
    let mut gnu_index = None;
    let mut coff_index = None;
    let mut cursor = 8usize;
    while cursor < archive.len() {
        let header_end = cursor.checked_add(60).ok_or(LinkerError::OffsetOverflow)?;
        let header = archive
            .get(cursor..header_end)
            .ok_or(LinkerError::InvalidArchive)?;
        if header.get(58..60) != Some(b"`\n") {
            return Err(LinkerError::InvalidArchive);
        }
        let stored_size =
            parse_archive_decimal(header.get(48..58).ok_or(LinkerError::InvalidArchive)?)?;
        let raw_name = trim_archive_field(header.get(..16).ok_or(LinkerError::InvalidArchive)?)?;
        if thin && raw_name.starts_with("#1/") {
            return Err(LinkerError::UnsupportedArchive);
        }
        let stored_in_archive = !thin
            || raw_name == "//"
            || raw_name == "/"
            || raw_name == "/SYM64/"
            || raw_name.starts_with("__.SYMDEF");
        let stored_end = header_end
            .checked_add(if stored_in_archive { stored_size } else { 0 })
            .ok_or(LinkerError::OffsetOverflow)?;
        let stored = archive
            .get(header_end..stored_end)
            .ok_or(LinkerError::InvalidArchive)?;

        if raw_name == "//" {
            string_table = Some(stored);
        } else if raw_name == "/" || raw_name == "/SYM64/" {
            if gnu_index.is_none() {
                gnu_index = Some((stored, raw_name == "/SYM64/"));
            } else if raw_name == "/" && coff_index.replace(stored).is_none() {
                // Microsoft COFF libraries carry a redundant second linker
                // member after the ordinary big-endian archive index.
            } else {
                return Err(LinkerError::InvalidArchive);
            }
        } else if raw_name != "/" && raw_name != "/SYM64/" && !raw_name.starts_with("__.SYMDEF") {
            let (name, bytes) = decode_archive_member(raw_name, stored, string_table)?;
            if !name.starts_with("__.SYMDEF") {
                if thin {
                    validate_thin_archive_member_path(name)?;
                }
                if decoded.length == MAX_ARCHIVE_MEMBERS {
                    return Err(LinkerError::TooManyArchiveMembers);
                }
                decoded.members[decoded.length] = ArchiveMember {
                    name,
                    bytes,
                    external: thin,
                };
                decoded.member_offsets[decoded.length] = cursor;
                decoded.length += 1;
            }
        }

        cursor = stored_end
            .checked_add(if stored_in_archive {
                stored_size & 1
            } else {
                0
            })
            .ok_or(LinkerError::OffsetOverflow)?;
        if cursor > archive.len() {
            return Err(LinkerError::InvalidArchive);
        }
    }
    if let Some((index, wide)) = gnu_index {
        decoded.has_symbol_index = true;
        decoded.symbol_length = decode_gnu_archive_index(
            index,
            wide,
            &decoded.member_offsets[..decoded.length],
            &mut decoded.symbols,
        )?;
    }
    if let Some(index) = coff_index {
        validate_coff_archive_second_index(index, &decoded.member_offsets[..decoded.length])?;
    }
    Ok(decoded)
}

fn validate_coff_archive_second_index(
    index: &[u8],
    member_offsets: &[usize],
) -> Result<(), LinkerError> {
    let member_count = read_archive_le(index, 0, 4)?;
    if member_count != member_offsets.len() || member_count > MAX_ARCHIVE_MEMBERS {
        return Err(LinkerError::InvalidArchive);
    }
    let offsets_end = 4usize
        .checked_add(
            member_count
                .checked_mul(4)
                .ok_or(LinkerError::OffsetOverflow)?,
        )
        .ok_or(LinkerError::OffsetOverflow)?;
    for (member, expected) in member_offsets.iter().copied().enumerate() {
        if read_archive_le(index, 4 + member * 4, 4)? != expected {
            return Err(LinkerError::InvalidArchive);
        }
    }
    let symbol_count = read_archive_le(index, offsets_end, 4)?;
    if symbol_count > MAX_ARCHIVE_SYMBOLS {
        return Err(LinkerError::TooManyArchiveSymbols);
    }
    let indices_start = offsets_end
        .checked_add(4)
        .ok_or(LinkerError::OffsetOverflow)?;
    let names_start = indices_start
        .checked_add(
            symbol_count
                .checked_mul(2)
                .ok_or(LinkerError::OffsetOverflow)?,
        )
        .ok_or(LinkerError::OffsetOverflow)?;
    index
        .get(..names_start)
        .ok_or(LinkerError::InvalidArchive)?;
    let mut name_cursor = names_start;
    for symbol in 0..symbol_count {
        let member = read_archive_le(index, indices_start + symbol * 2, 2)?;
        if member == 0 || member > member_count {
            return Err(LinkerError::InvalidArchive);
        }
        let suffix = index
            .get(name_cursor..)
            .ok_or(LinkerError::InvalidArchive)?;
        let length = suffix
            .iter()
            .position(|byte| *byte == 0)
            .ok_or(LinkerError::InvalidArchive)?;
        let name =
            core::str::from_utf8(&suffix[..length]).map_err(|_| LinkerError::InvalidArchive)?;
        validate_symbol(name).map_err(|_| LinkerError::InvalidArchive)?;
        name_cursor = name_cursor
            .checked_add(length + 1)
            .ok_or(LinkerError::OffsetOverflow)?;
    }
    // LLVM archive indexes may zero-pad the symbol names through the next
    // eight-byte boundary, including a four-byte pad after an empty index.
    // Keep that compatibility bounded and reject every nonzero trailing byte.
    let padding = index
        .get(name_cursor..)
        .ok_or(LinkerError::InvalidArchive)?;
    if padding.len() > 7 || padding.iter().any(|byte| *byte != 0) {
        return Err(LinkerError::InvalidArchive);
    }
    Ok(())
}

fn validate_thin_archive_member_path(path: &str) -> Result<(), LinkerError> {
    if path.is_empty()
        || path.starts_with('/')
        || path.starts_with('\\')
        || path.contains(':')
        || path
            .split(|character| character == '/' || character == '\\')
            .any(|component| component.is_empty() || matches!(component, "." | ".."))
    {
        return Err(LinkerError::InvalidArchive);
    }
    Ok(())
}

fn decode_archive_member<'a>(
    raw_name: &'a str,
    stored: &'a [u8],
    string_table: Option<&'a [u8]>,
) -> Result<(&'a str, &'a [u8]), LinkerError> {
    if let Some(length) = raw_name.strip_prefix("#1/") {
        let name_length = parse_archive_usize(length.as_bytes())?;
        let name_bytes = stored
            .get(..name_length)
            .ok_or(LinkerError::InvalidArchive)?;
        let name = core::str::from_utf8(name_bytes).map_err(|_| LinkerError::InvalidArchive)?;
        return Ok((name, &stored[name_length..]));
    }
    if let Some(offset) = raw_name.strip_prefix('/') {
        let offset = parse_archive_usize(offset.as_bytes())?;
        let strings = string_table.ok_or(LinkerError::InvalidArchive)?;
        let suffix = strings.get(offset..).ok_or(LinkerError::InvalidArchive)?;
        let gnu_end = suffix.windows(2).position(|bytes| bytes == b"/\n");
        let coff_end = suffix.iter().position(|byte| *byte == 0);
        let end = match (gnu_end, coff_end) {
            (Some(gnu), Some(coff)) => core::cmp::min(gnu, coff),
            (Some(gnu), None) => gnu,
            (None, Some(coff)) => coff,
            (None, None) => return Err(LinkerError::InvalidArchive),
        };
        let name = core::str::from_utf8(&suffix[..end]).map_err(|_| LinkerError::InvalidArchive)?;
        return Ok((name, stored));
    }
    Ok((raw_name.strip_suffix('/').unwrap_or(raw_name), stored))
}

fn decode_gnu_archive_index<'a>(
    index: &'a [u8],
    wide: bool,
    member_offsets: &[usize],
    symbols: &mut [ArchiveSymbol<'a>; MAX_ARCHIVE_SYMBOLS],
) -> Result<usize, LinkerError> {
    let width = if wide { 8 } else { 4 };
    let count = read_archive_be(index, 0, width)?;
    if count > symbols.len() {
        return Err(LinkerError::TooManyArchiveSymbols);
    }
    let offsets_end = width
        .checked_add(
            count
                .checked_mul(width)
                .ok_or(LinkerError::OffsetOverflow)?,
        )
        .ok_or(LinkerError::OffsetOverflow)?;
    index
        .get(..offsets_end)
        .ok_or(LinkerError::InvalidArchive)?;
    let mut name_cursor = offsets_end;
    for symbol_index in 0..count {
        let offset = read_archive_be(index, width + symbol_index * width, width)?;
        let member_index = member_offsets
            .iter()
            .position(|candidate| *candidate == offset)
            .ok_or(LinkerError::InvalidArchive)?;
        let suffix = index
            .get(name_cursor..)
            .ok_or(LinkerError::InvalidArchive)?;
        let length = suffix
            .iter()
            .position(|byte| *byte == 0)
            .ok_or(LinkerError::InvalidArchive)?;
        let name =
            core::str::from_utf8(&suffix[..length]).map_err(|_| LinkerError::InvalidArchive)?;
        validate_symbol(name).map_err(|_| LinkerError::InvalidArchive)?;
        symbols[symbol_index] = ArchiveSymbol {
            symbol: name,
            member_index,
        };
        name_cursor = name_cursor
            .checked_add(length + 1)
            .ok_or(LinkerError::OffsetOverflow)?;
    }
    // LLVM uses the same bounded zero padding for ordinary big-endian symbol
    // indexes, notably four bytes after a zero-symbol index in tiny rlibs.
    let padding = index
        .get(name_cursor..)
        .ok_or(LinkerError::InvalidArchive)?;
    if padding.len() > 7 || padding.iter().any(|byte| *byte != 0) {
        return Err(LinkerError::InvalidArchive);
    }
    Ok(count)
}

fn read_archive_be(bytes: &[u8], offset: usize, width: usize) -> Result<usize, LinkerError> {
    let field = bytes
        .get(offset..offset + width)
        .ok_or(LinkerError::InvalidArchive)?;
    let mut value = 0usize;
    for byte in field {
        value = value
            .checked_mul(256)
            .and_then(|value| value.checked_add(usize::from(*byte)))
            .ok_or(LinkerError::OffsetOverflow)?;
    }
    Ok(value)
}

fn read_archive_le(bytes: &[u8], offset: usize, width: usize) -> Result<usize, LinkerError> {
    let field = bytes
        .get(offset..offset + width)
        .ok_or(LinkerError::InvalidArchive)?;
    let mut value = 0usize;
    for byte in field.iter().rev() {
        value = value
            .checked_mul(256)
            .and_then(|value| value.checked_add(usize::from(*byte)))
            .ok_or(LinkerError::OffsetOverflow)?;
    }
    Ok(value)
}

fn trim_archive_field(field: &[u8]) -> Result<&str, LinkerError> {
    let end = field
        .iter()
        .rposition(|byte| *byte != b' ')
        .map_or(0, |i| i + 1);
    core::str::from_utf8(&field[..end]).map_err(|_| LinkerError::InvalidArchive)
}

fn parse_archive_decimal(field: &[u8]) -> Result<usize, LinkerError> {
    let end = field
        .iter()
        .position(|byte| *byte == b' ')
        .unwrap_or(field.len());
    parse_archive_usize(&field[..end])
}

pub(super) fn parse_archive_usize(digits: &[u8]) -> Result<usize, LinkerError> {
    if digits.is_empty() || digits.iter().any(|byte| !byte.is_ascii_digit()) {
        return Err(LinkerError::InvalidArchive);
    }
    let mut value = 0usize;
    for digit in digits {
        value = value
            .checked_mul(10)
            .and_then(|value| value.checked_add(usize::from(*digit - b'0')))
            .ok_or(LinkerError::OffsetOverflow)?;
    }
    Ok(value)
}
