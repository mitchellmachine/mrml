use std::fs::{self, File, Metadata};
use std::io::{self, Read};
use std::path::Path;

#[derive(Debug)]
pub(super) enum ReadError {
    Metadata(io::Error),
    Read(io::Error),
    NotRegular,
    Size(u64),
}

pub(super) fn read_regular_utf8(
    path: &Path,
    minimum: u64,
    maximum: u64,
) -> Result<String, ReadError> {
    // Reject ordinary non-file paths before opening (notably named pipes).
    // Check the opened file too, but enforce the cap on the bytes actually read.
    check_metadata(
        fs::metadata(path).map_err(ReadError::Metadata)?,
        minimum,
        maximum,
    )?;
    let file = File::open(path).map_err(ReadError::Read)?;
    check_metadata(
        file.metadata().map_err(ReadError::Metadata)?,
        minimum,
        maximum,
    )?;
    read_utf8(file, minimum, maximum)
}

fn check_metadata(metadata: Metadata, minimum: u64, maximum: u64) -> Result<(), ReadError> {
    if !metadata.is_file() {
        return Err(ReadError::NotRegular);
    }
    check_size(metadata.len(), minimum, maximum)
}

fn check_size(bytes: u64, minimum: u64, maximum: u64) -> Result<(), ReadError> {
    if bytes < minimum || bytes > maximum {
        return Err(ReadError::Size(bytes));
    }
    Ok(())
}

fn read_utf8(reader: impl Read, minimum: u64, maximum: u64) -> Result<String, ReadError> {
    let mut bytes = Vec::new();
    reader
        .take(maximum.saturating_add(1))
        .read_to_end(&mut bytes)
        .map_err(ReadError::Read)?;
    check_size(bytes.len() as u64, minimum, maximum)?;
    String::from_utf8(bytes).map_err(|_| {
        ReadError::Read(io::Error::new(
            io::ErrorKind::InvalidData,
            "stream did not contain valid UTF-8",
        ))
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    #[test]
    fn accepts_valid_text_at_either_boundary() {
        assert_eq!(read_utf8(&b"hello"[..], 1, 5).unwrap(), "hello");
        assert_eq!(read_utf8(&b"h"[..], 1, 5).unwrap(), "h");
    }

    #[test]
    fn reads_no_more_than_one_byte_beyond_the_cap() {
        let mut source = Cursor::new(b"ordinary input");
        assert!(matches!(
            read_utf8(&mut source, 0, 5),
            Err(ReadError::Size(6))
        ));
        assert_eq!(source.position(), 6);
    }

    #[test]
    fn honors_each_callers_empty_file_policy() {
        assert_eq!(read_utf8(&b""[..], 0, 5).unwrap(), "");
        assert!(matches!(read_utf8(&b""[..], 1, 5), Err(ReadError::Size(0))));
    }

    #[test]
    fn rejects_invalid_utf8_after_reading_within_the_bound() {
        assert!(matches!(
            read_utf8(&[0xff][..], 0, 5),
            Err(ReadError::Read(error)) if error.kind() == io::ErrorKind::InvalidData
        ));
    }
}
