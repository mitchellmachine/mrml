//! One pull step for a caller-buffered, already negotiated link.
//!
//! Keep the current input slice until it has been accepted. Each call visits
//! one buffered cell first, or appends just the prefix that fits. Call again
//! after either kind of progress. When the step returns [Progress::NeedInput],
//! ask the source for at most the smaller of nonempty scratch space and
//! [CellFeed::remaining_capacity]. Retain any unaccepted suffix in caller
//! storage. Size the feed for the largest cell the caller expects to handle.
//!
//! The visitor borrows a framed cell for the duration of the call. Peer
//! authentication and admission remain with the transport owner. For an
//! admitted stream, keep polling retirement until the owner confirms drain
//! before reusing the slot.

#![no_std]
#![forbid(unsafe_code)]

use mrml_tor::wire::cell_feed::{CellFeed, Error, FedCell};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Progress {
    CellDelivered,
    Appended(usize),
    NeedInput,
}

/// Visit one cell or accept a prefix of the current chunk. On a visit the
/// current chunk is unchanged. On an append only its accepted prefix advances.
pub fn pull_step(
    feed: &mut CellFeed<'_, '_>,
    input: &mut &[u8],
    visit: impl FnOnce(FedCell<'_>),
) -> Result<Progress, Error> {
    if let Some(cell) = feed.next_cell()? {
        visit(cell);
        return Ok(Progress::CellDelivered);
    }
    let capacity = feed.remaining_capacity();
    if capacity == 0 {
        return Err(Error::ReadLimit);
    }
    if input.is_empty() {
        return Ok(Progress::NeedInput);
    }
    let count = input.len().min(capacity);
    let (prefix, suffix) = input.split_at(count);
    feed.append(prefix)?;
    *input = suffix;
    Ok(Progress::Appended(count))
}

#[cfg(test)]
mod tests {
    use super::*;
    use mrml_tor::wire::{RELAY_BODY_LEN, cell::Framing, versions::Negotiated};

    const VARIABLE: [u8; 9] = [0, 0, 0, 0, 128, 0, 2, 0, 0];
    const FIXED_LEN: usize = 5 + RELAY_BODY_LEN;

    fn cells() -> [u8; VARIABLE.len() + FIXED_LEN] {
        let mut bytes = [0; VARIABLE.len() + FIXED_LEN];
        bytes[..VARIABLE.len()].copy_from_slice(&VARIABLE);
        // A known NETINFO fixture with documentation IPv4 addresses.
        bytes[VARIABLE.len()..][..22].copy_from_slice(&[
            0, 0, 0, 0, 8, 0, 0, 0, 0, 4, 4, 192, 0, 2, 4, 1, 4, 4, 198, 51, 100, 7,
        ]);
        bytes
    }

    #[test]
    fn tiny_scratch_reads_variable_then_fixed_in_order() {
        let link = Negotiated::from_initial(&[0, 0, 7, 0, 2, 0, 4]).unwrap();
        let bytes = cells();
        let expected = [&bytes[..VARIABLE.len()], &bytes[VARIABLE.len()..]];
        let mut remaining = &bytes[..];
        let mut storage = [0; FIXED_LEN];
        let mut scratch = [0; 3];
        let mut feed = CellFeed::new(&link, &mut storage);
        let mut seen = 0;

        for budget in [1, 3, 2].into_iter().cycle() {
            if remaining.is_empty() {
                break;
            }
            let count = budget
                .min(scratch.len())
                .min(feed.remaining_capacity())
                .min(remaining.len());
            assert!(count > 0);
            let (read, remaining_source) = remaining.split_at(count);
            scratch[..count].copy_from_slice(read);
            remaining = remaining_source;

            let mut staged = &scratch[..count];
            loop {
                match pull_step(&mut feed, &mut staged, |cell| {
                    assert_eq!(cell.encoded, expected[seen]);
                    seen += 1;
                })
                .unwrap()
                {
                    Progress::Appended(count) => assert!(count > 0),
                    Progress::CellDelivered => {}
                    Progress::NeedInput => break,
                }
            }
            assert!(staged.is_empty());
        }
        assert_eq!(seen, 2);
        assert!(feed.unread().is_empty());
    }

    #[test]
    fn short_reads_charge_only_returned_bytes_against_capacity() {
        let link = Negotiated::from_initial(&[0, 0, 7, 0, 2, 0, 5]).unwrap();
        let bytes = cells();
        let expected = [&bytes[..VARIABLE.len()], &bytes[VARIABLE.len()..]];
        let mut source = &bytes[..];
        let mut storage = [0; FIXED_LEN];
        let mut scratch = [0xa5; FIXED_LEN];
        let mut feed = CellFeed::new(&link, &mut storage);
        let mut seen = 0;

        // The first two fills return less than requested. The second
        // finishes VPADDING and also leaves four NETINFO bytes in the feed.
        let reads = [
            (13, 13, 4, &bytes[..4]),
            (13, 13, 9, &bytes[VARIABLE.len()..13]),
            (FIXED_LEN, FIXED_LEN - 4, FIXED_LEN - 4, &[][..]),
        ];
        for (budget, expected_request, returned, expected_unread) in reads {
            let requested = budget.min(scratch.len()).min(feed.remaining_capacity());
            assert_eq!(requested, expected_request);
            let (fragment, rest) = source.split_at(returned);
            let output = &mut scratch[..requested];
            output[..returned].copy_from_slice(fragment);
            source = rest;

            let mut staged = &output[..returned];
            assert_eq!(
                pull_step(&mut feed, &mut staged, |_| unreachable!()),
                Ok(Progress::Appended(returned))
            );
            assert!(staged.is_empty());
            loop {
                match pull_step(&mut feed, &mut staged, |cell| {
                    assert_eq!(cell.encoded, expected[seen]);
                    seen += 1;
                })
                .unwrap()
                {
                    Progress::CellDelivered => {}
                    Progress::NeedInput => break,
                    Progress::Appended(_) => unreachable!(),
                }
            }
            assert_eq!(feed.unread(), expected_unread);
            assert_eq!(feed.remaining_capacity(), FIXED_LEN - expected_unread.len());
        }
        assert!(source.is_empty());
        assert_eq!(seen, expected.len());
    }

    #[test]
    fn draining_a_full_feed_keeps_the_caller_suffix_for_the_next_step() {
        let link = Negotiated::from_initial(&[0, 0, 7, 0, 2, 0, 5]).unwrap();
        let bytes = cells();
        let mut storage = [0; FIXED_LEN];
        let mut feed = CellFeed::new(&link, &mut storage);

        let mut chunk = &bytes[..4];
        assert_eq!(
            pull_step(&mut feed, &mut chunk, |_| unreachable!()),
            Ok(Progress::Appended(4))
        );
        assert_eq!(
            pull_step(&mut feed, &mut chunk, |_| unreachable!()),
            Ok(Progress::NeedInput)
        );

        let mut chunk = &bytes[4..];
        assert_eq!(
            pull_step(&mut feed, &mut chunk, |_| unreachable!()),
            Ok(Progress::Appended(FIXED_LEN - 4))
        );
        assert_eq!(feed.remaining_capacity(), 0);
        assert_eq!(chunk, &bytes[FIXED_LEN..]);
        assert_eq!(
            pull_step(&mut feed, &mut chunk, |cell| {
                assert_eq!(cell.frame.framing, Framing::Variable);
                assert_eq!(cell.encoded, VARIABLE);
            }),
            Ok(Progress::CellDelivered)
        );
        assert_eq!(chunk, &bytes[FIXED_LEN..]);
        assert_eq!(feed.unread(), &bytes[VARIABLE.len()..FIXED_LEN]);

        assert_eq!(
            pull_step(&mut feed, &mut chunk, |_| unreachable!()),
            Ok(Progress::Appended(VARIABLE.len()))
        );
        assert!(chunk.is_empty());
        assert_eq!(
            pull_step(&mut feed, &mut chunk, |cell| {
                assert_eq!(cell.frame.framing, Framing::Fixed);
                assert_eq!(cell.encoded, &bytes[VARIABLE.len()..]);
            }),
            Ok(Progress::CellDelivered)
        );
        assert!(feed.unread().is_empty());
        assert_eq!(
            pull_step(&mut feed, &mut chunk, |_| unreachable!()),
            Ok(Progress::NeedInput)
        );
    }
}
