//! Incremental handoff from the initial VERSIONS cell to negotiated framing.
//!
//! Feed initial bytes into [InitialOffer::receive] until it returns a
//! [Negotiated] value. Then start a [CellFeed](mrml_tor::wire::cell_feed::CellFeed)
//! and append bytes from the same
//! input slice, bounded by its remaining capacity. Keep unaccepted bytes in
//! caller storage. The handoff leaves coalesced wide cells at their original
//! addresses and sends only the complete narrow cell to version selection.
//!
//! Link framing is separate from peer authentication, circuit admission, and
//! stream retirement. The transport owner must establish those independently
//! before supplying an admitted stream or confirming its reuse.

#![no_std]
#![forbid(unsafe_code)]

use mrml_tor::wire::versions::{Error, Negotiated};

const NARROW_HEADER: usize = 5;

/// Storage for the narrow header and the codec's bounded 64-byte offer.
pub const INITIAL_OFFER_CAPACITY: usize = NARROW_HEADER + 64;

/// Stores only the initial cell. The caller retains the current input slice.
pub struct InitialOffer<'a> {
    storage: &'a mut [u8; INITIAL_OFFER_CAPACITY],
    received: usize,
}

impl<'a> InitialOffer<'a> {
    pub fn new(storage: &'a mut [u8; INITIAL_OFFER_CAPACITY]) -> Self {
        Self {
            storage,
            received: 0,
        }
    }

    /// Consume available initial-cell bytes. An incomplete offer yields
    /// None. On completion, input begins at the first post-negotiation byte.
    pub fn receive(&mut self, input: &mut &[u8]) -> Result<Option<Negotiated>, Error> {
        self.fill_through(NARROW_HEADER, input);
        if self.received < NARROW_HEADER {
            return Ok(None);
        }

        // Read only the length for buffering. The codec validates the cell.
        let body_len = u16::from_be_bytes([self.storage[3], self.storage[4]]);
        let end = NARROW_HEADER + usize::from(body_len);
        if end > self.storage.len() {
            return Err(Error::OfferTooLarge);
        }
        self.fill_through(end, input);
        if self.received < end {
            return Ok(None);
        }
        Negotiated::from_initial(&self.storage[..end]).map(Some)
    }

    fn fill_through(&mut self, end: usize, input: &mut &[u8]) {
        let count = end.saturating_sub(self.received).min(input.len());
        let (prefix, remainder) = input.split_at(count);
        let next = self.received + count;
        self.storage[self.received..next].copy_from_slice(prefix);
        self.received = next;
        *input = remainder;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use mrml_tor::wire::{RELAY_BODY_LEN, cell::Framing, cell_feed::CellFeed};

    const V4: &[u8] = &[0, 0, 7, 0, 2, 0, 4];
    const V5: &[u8] = &[0, 0, 7, 0, 4, 0, 4, 0, 5];

    #[test]
    fn fragmented_header_and_payload_select_both_versions() {
        for (offer, version) in [(V4, 4), (V5, 5)] {
            let mut storage = [0; INITIAL_OFFER_CAPACITY];
            let mut initial = InitialOffer::new(&mut storage);

            for mut chunk in [&offer[..2], &offer[2..4], &offer[4..6]] {
                assert_eq!(initial.receive(&mut chunk), Ok(None));
                assert!(chunk.is_empty());
            }

            let mut tail = &offer[6..];
            let link = initial.receive(&mut tail).unwrap().unwrap();
            assert_eq!(link.version(), version);
            assert!(tail.is_empty());
        }
    }

    #[test]
    fn coalesced_offer_tail_leaves_the_wide_cells_in_place() {
        const VPADDING: [u8; 9] = [0, 0, 0, 0, 128, 0, 2, 0, 0];
        const PADDING: [u8; 5 + RELAY_BODY_LEN] = [0; 5 + RELAY_BODY_LEN];
        const SPLIT: usize = NARROW_HEADER + 1;

        let tail_len = V5.len() - SPLIT;
        let mut coalesced = [0; V5.len() - SPLIT + VPADDING.len() + PADDING.len()];
        coalesced[..tail_len].copy_from_slice(&V5[SPLIT..]);
        coalesced[tail_len..][..VPADDING.len()].copy_from_slice(&VPADDING);
        coalesced[tail_len + VPADDING.len()..].copy_from_slice(&PADDING);

        let mut scratch = [0; INITIAL_OFFER_CAPACITY];
        let mut chunk = &coalesced[..];
        let link = {
            let mut initial = InitialOffer::new(&mut scratch);
            let mut first = &V5[..SPLIT];
            assert_eq!(initial.receive(&mut first), Ok(None));
            assert!(first.is_empty());
            initial.receive(&mut chunk).unwrap().unwrap()
        };
        assert_eq!(link.version(), 5);
        assert_eq!(chunk, &coalesced[tail_len..]);
        assert_eq!(chunk.as_ptr(), coalesced[tail_len..].as_ptr());

        let mut cell_storage = [0; VPADDING.len() + PADDING.len()];
        let mut feed = CellFeed::new(&link, &mut cell_storage);
        feed.append(chunk).unwrap();

        let variable = feed.next_cell().unwrap().unwrap();
        assert_eq!(variable.frame.framing, Framing::Variable);
        assert_eq!(variable.encoded, VPADDING);
        assert_eq!(feed.unread(), PADDING);

        let fixed = feed.next_cell().unwrap().unwrap();
        assert_eq!(fixed.frame.framing, Framing::Fixed);
        assert_eq!(fixed.encoded, PADDING);
        assert!(feed.unread().is_empty());
    }
}
