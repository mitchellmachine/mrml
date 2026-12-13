//! A bounded, caller-buffered feed for negotiated Tor link cells.
#![forbid(unsafe_code)]

use super::cell::{self, CellFrame};
use super::versions::Negotiated;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    /// An append exceeded free space, or an incomplete cell filled the buffer.
    ReadLimit,
    Frame(cell::Error),
}

/// One complete cell borrowed from the feed's storage.
pub struct FedCell<'a> {
    pub frame: CellFrame<'a>,
    /// The original header and body, for command-specific readers.
    pub encoded: &'a [u8],
}

/// Retains unconsumed bytes from split or coalesced reads on a negotiated v4
/// or v5 link. This only frames bytes. It neither reads a transport nor
/// validates command semantics or peer identity.
pub struct CellFeed<'link, 'buf> {
    link: &'link Negotiated,
    storage: &'buf mut [u8],
    start: usize,
    end: usize,
}

impl<'link, 'buf> CellFeed<'link, 'buf> {
    /// Begin with empty caller-owned storage. Its size bounds retained bytes.
    pub fn new(link: &'link Negotiated, storage: &'buf mut [u8]) -> Self {
        Self {
            link,
            storage,
            start: 0,
            end: 0,
        }
    }

    /// The exact retained suffix, including any incomplete cell.
    pub fn unread(&self) -> &[u8] {
        &self.storage[self.start..self.end]
    }

    /// How many bytes can be appended, including space reclaimed as needed.
    pub fn remaining_capacity(&self) -> usize {
        self.storage.len() - self.unread().len()
    }

    /// Retain a whole read. An oversized input leaves the unread bytes intact.
    pub fn append(&mut self, input: &[u8]) -> Result<(), Error> {
        if input.len() > self.remaining_capacity() {
            return Err(Error::ReadLimit);
        }
        if input.len() > self.storage.len() - self.end {
            self.storage.copy_within(self.start..self.end, 0);
            self.end -= self.start;
            self.start = 0;
        }
        let end = self.end + input.len();
        self.storage[self.end..end].copy_from_slice(input);
        self.end = end;
        Ok(())
    }

    /// Borrow and advance past one complete cell. While the cell is borrowed,
    /// the feed cannot be appended to or advanced. Incomplete input is left
    /// intact. If it fills the storage, a larger buffer is needed to continue.
    pub fn next_cell(&mut self) -> Result<Option<FedCell<'_>>, Error> {
        let input = &self.storage[self.start..self.end];
        let Some((frame, suffix)) = self.link.inspect_cell_prefix(input).map_err(Error::Frame)?
        else {
            return if !input.is_empty() && input.len() == self.storage.len() {
                Err(Error::ReadLimit)
            } else {
                Ok(None)
            };
        };
        let encoded = &input[..input.len() - suffix.len()];
        self.start = self.end - suffix.len();
        Ok(Some(FedCell { frame, encoded }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::wire::{CELL_BODY_LEN, cell::Framing};

    const VARIABLE: [u8; 9] = [0, 0, 0, 0, 128, 0, 2, 0x11, 0x22];
    const EMPTY_VARIABLE: [u8; 7] = [0, 0, 0, 0, 128, 0, 0];

    fn link(version: u8) -> Negotiated {
        Negotiated::from_initial(&[0, 0, 7, 0, 2, 0, version]).unwrap()
    }

    #[test]
    fn returns_ordered_cells_and_keeps_the_split_suffix() {
        let mut fixed = [0; 5 + CELL_BODY_LEN];
        fixed[5] = 0x34;
        fixed[fixed.len() - 1] = 0x12;
        let mut first_read = [0; 5 + 3];
        first_read[..5].copy_from_slice(&VARIABLE[4..]);
        first_read[5..].copy_from_slice(&fixed[..3]);
        let mut last_read = [0; 5 + CELL_BODY_LEN - 3 + EMPTY_VARIABLE.len()];
        let fixed_tail = fixed.len() - 3;
        last_read[..fixed_tail].copy_from_slice(&fixed[3..]);
        last_read[fixed_tail..].copy_from_slice(&EMPTY_VARIABLE);

        for version in [4, 5] {
            let link = link(version);
            let mut storage = [0; 5 + CELL_BODY_LEN + EMPTY_VARIABLE.len()];
            let buffer_start = storage.as_ptr();
            let mut feed = CellFeed::new(&link, &mut storage);

            assert!(feed.next_cell().unwrap().is_none());
            feed.append(&VARIABLE[..4]).unwrap();
            assert!(feed.next_cell().unwrap().is_none());
            assert_eq!(feed.unread(), &VARIABLE[..4]);
            feed.append(&first_read).unwrap();

            let first = feed.next_cell().unwrap().unwrap();
            assert_eq!(first.encoded, &VARIABLE);
            assert_eq!(first.encoded.as_ptr(), buffer_start);
            assert_eq!(first.frame.framing, Framing::Variable);
            assert_eq!(first.frame.body, &VARIABLE[7..]);
            assert!(feed.next_cell().unwrap().is_none());
            assert_eq!(feed.unread(), &fixed[..3]);

            // This read fits only by reclaiming the consumed prefix.
            assert_eq!(feed.remaining_capacity(), last_read.len());
            feed.append(&last_read).unwrap();
            let second = feed.next_cell().unwrap().unwrap();
            assert_eq!(second.encoded, &fixed);
            assert_eq!(second.encoded.as_ptr(), buffer_start);
            assert_eq!(second.frame.framing, Framing::Fixed);
            assert_eq!(second.frame.body, &fixed[5..]);
            assert_eq!(feed.unread(), &EMPTY_VARIABLE);

            let third = feed.next_cell().unwrap().unwrap();
            assert_eq!(third.encoded, &EMPTY_VARIABLE);
            assert!(third.frame.body.is_empty());
            assert!(feed.next_cell().unwrap().is_none());
            assert_eq!(
                feed.remaining_capacity(),
                fixed.len() + EMPTY_VARIABLE.len()
            );
        }
    }

    #[test]
    fn refuses_over_limit_reads_without_losing_retained_bytes() {
        for version in [4, 5] {
            let link = link(version);
            let mut storage = [0; VARIABLE.len() + 2];
            let mut feed = CellFeed::new(&link, &mut storage);
            feed.append(&VARIABLE[..8]).unwrap();
            assert!(feed.next_cell().unwrap().is_none());
            assert!(matches!(feed.append(&VARIABLE), Err(Error::ReadLimit)));
            assert_eq!(feed.unread(), &VARIABLE[..8]);

            // A complete cell can still be delivered when the feed is full.
            feed.append(&[VARIABLE[8], 0, 0]).unwrap();
            assert_eq!(feed.remaining_capacity(), 0);
            assert_eq!(feed.next_cell().unwrap().unwrap().encoded, &VARIABLE);
            assert_eq!(feed.unread(), &[0, 0]);
            assert!(feed.next_cell().unwrap().is_none());

            // An ordinary fixed-width cell cannot fit in this small buffer.
            feed.append(&[0; VARIABLE.len()]).unwrap();
            assert!(matches!(feed.next_cell(), Err(Error::ReadLimit)));
            assert_eq!(feed.unread(), &[0; VARIABLE.len() + 2]);
        }
    }
}
