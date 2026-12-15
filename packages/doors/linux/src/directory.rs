//! Hosted continuation state for one caller-admitted directory listing.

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
}
