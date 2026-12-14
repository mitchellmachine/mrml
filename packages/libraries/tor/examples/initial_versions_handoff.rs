//! Incremental handoff from the initial VERSIONS cell to negotiated framing.
//!
//! Feed initial bytes into [InitialOffer::receive] until it returns a
//! [Negotiated](mrml_tor::wire::versions::Negotiated) value. Then start a
//! [CellFeed](mrml_tor::wire::cell_feed::CellFeed)
//! and append bytes from the same input slice, bounded by its remaining
//! capacity. Keep unaccepted bytes in caller storage. The handoff leaves coalesced wide cells at their original
//! addresses and sends only the complete narrow cell to version selection.
//!
//! Link framing is separate from peer authentication, circuit admission, and
//! stream retirement. The transport owner must establish those independently
//! before supplying an admitted stream or confirming its reuse.

#![no_std]
#![forbid(unsafe_code)]

pub use mrml_tor::wire::versions::{INITIAL_OFFER_CAPACITY, InitialOffer};

#[cfg(test)]
mod tests {
    use super::*;
    use mrml_tor::wire::{RELAY_BODY_LEN, cell::Framing, cell_feed::CellFeed};
    use mrml_tor::wire::versions::InitialOfferError;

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
    fn completed_offer_returns_once_and_leaves_cell_bytes_untouched() {
        let padding = [0; 5 + RELAY_BODY_LEN];
        let mut coalesced = [0; V5.len() + 5 + RELAY_BODY_LEN];
        coalesced[..V5.len()].copy_from_slice(V5);
        coalesced[V5.len()..].copy_from_slice(&padding);

        let mut storage = [0; INITIAL_OFFER_CAPACITY];
        let mut initial = InitialOffer::new(&mut storage);
        let mut chunk = &coalesced[..];
        let link = initial.receive(&mut chunk).unwrap().unwrap();
        assert_eq!(link.version(), 5);
        let suffix = &coalesced[V5.len()..];

        assert_eq!(chunk, suffix);
        assert_eq!(
            initial.receive(&mut chunk),
            Err(InitialOfferError::AlreadyFinished)
        );
        assert_eq!(chunk, suffix);
        assert_eq!(chunk.as_ptr(), suffix.as_ptr());

        let mut cell_storage = [0; 5 + RELAY_BODY_LEN];
        let mut feed = CellFeed::new(&link, &mut cell_storage);
        feed.append(chunk).unwrap();
        assert_eq!(feed.next_cell().unwrap().unwrap().encoded, padding);
        assert!(feed.unread().is_empty());
    }

    #[test]
    fn coalesced_offer_tail_leaves_the_wide_cells_in_place() {
        const VPADDING: [u8; 9] = [0, 0, 0, 0, 128, 0, 2, 0, 0];
        const PADDING: [u8; 5 + RELAY_BODY_LEN] = [0; 5 + RELAY_BODY_LEN];
        const SPLIT: usize = 6; // Five-byte header plus one payload byte.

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
