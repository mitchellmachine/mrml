//! Hosted continuation state for one caller-admitted directory listing.

use crate::dirent::{Dirent64Entry, Dirent64WriteError, write_record};

enum Position<Cursor> {
    Initial,
    Continue(Cursor),
    Exhausted,
}

/// Keeps the position of one caller-owned directory enumeration.
///
/// The caller must keep using the same admitted listing. This value
/// retains an opaque continuation and carries no directory authority.
pub struct DirectoryListing<Cursor> {
    position: Position<Cursor>,
}

impl<Cursor> Default for DirectoryListing<Cursor> {
    fn default() -> Self {
        Self {
            position: Position::Initial,
        }
    }
}

/// Why a directory record page stopped after its completed prefix.
#[derive(Debug, Eq, PartialEq)]
pub enum Dirent64PageEnd<Error> {
    /// The provider reached the end of the admitted listing.
    Exhausted,
    /// There is insufficient space for another complete record.
    BufferFull,
    /// The next entry's name length cannot be represented.
    InvalidNameLength,
    /// The caller's provider failed to supply the next entry.
    ProviderError(Error),
}

/// A completed record prefix and the reason the page ended.
#[derive(Debug, Eq, PartialEq)]
pub struct Dirent64Page<Error> {
    pub bytes_written: usize,
    pub end: Dirent64PageEnd<Error>,
}

impl<Cursor> DirectoryListing<Cursor> {
    /// Reads one page through the caller's admitted provider.
    ///
    /// The provider receives `None` for the first page or the saved cursor
    /// for a later page. It returns the number of rows it wrote and an
    /// optional next cursor. A successful final page can still report rows.
    /// Failure leaves the cursor unchanged. Once exhausted, this method
    /// returns zero without calling the provider or touching the output.
    pub fn read_page<Row, Error>(
        &mut self,
        output: &mut [Row],
        provider: impl FnOnce(Option<&Cursor>, &mut [Row]) -> Result<(usize, Option<Cursor>), Error>,
    ) -> Result<usize, Error> {
        let cursor = match &self.position {
            Position::Initial => None,
            Position::Continue(cursor) => Some(cursor),
            Position::Exhausted => return Ok(0),
        };
        let (written, next) = provider(cursor, output)?;
        self.position = match next {
            Some(cursor) => Position::Continue(cursor),
            None => Position::Exhausted,
        };
        Ok(written)
    }

    /// Writes as many complete records as fit in the caller's output slice.
    ///
    /// The provider returns one admitted entry and its optional successor cursor.
    /// `None` in place of an entry means EOF. The caller retains admission and
    /// supplies an already validated name and any guest-visible position.
    /// The cursor advances only after a complete write. A record that does not
    /// fit stays pending, and a provider or encoding error reports any prefix
    /// already committed. Only that prefix changes in the output.
    pub fn read_dirent64_page<Name: AsRef<[u8]>, Error>(
        &mut self,
        output: &mut [u8],
        mut provider: impl FnMut(Option<&Cursor>) -> Result<Option<(Dirent64Entry<Name>, Option<Cursor>)>, Error>,
    ) -> Dirent64Page<Error> {
        let mut bytes_written = 0;
        let end = loop {
            if matches!(&self.position, Position::Exhausted) {
                break Dirent64PageEnd::Exhausted;
            }
            if bytes_written == output.len() {
                break Dirent64PageEnd::BufferFull;
            }

            let result = self.read_page(&mut output[bytes_written..], |cursor, space| {
                let Some((entry, next)) = provider(cursor).map_err(Dirent64PageEnd::ProviderError)?
                else {
                    return Ok((0, None));
                };
                let count = write_record(
                    space,
                    entry.inode,
                    entry.stream_position,
                    entry.file_type,
                    entry.name.as_ref(),
                )
                .map_err(|error| match error {
                    Dirent64WriteError::NameLength => Dirent64PageEnd::InvalidNameLength,
                    Dirent64WriteError::DestinationTooShort => Dirent64PageEnd::BufferFull,
                })?;
                Ok((count, next))
            });
            match result {
                Ok(count) => bytes_written += count,
                Err(end) => break end,
            }
        };
        Dirent64Page { bytes_written, end }
    }
}
