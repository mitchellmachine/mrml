//! Bounded replay of locally authored link fixtures without a transport.

use super::cell_feed::{self, CellFeed, FedCell};
use super::netinfo;
use super::padding_negotiate::UnverifiedPaddingRequest;
use super::padding_negotiate_frame;
use super::versions::{self, Negotiated};
use core::net::{IpAddr, Ipv4Addr};

const FIXED_LEN: usize = 5 + super::CELL_BODY_LEN;
const VPADDING: [u8; 9] = [0, 0, 0, 0, 128, 0, 2, 0, 0];

#[derive(Debug, PartialEq, Eq)]
enum Error {
    IncompleteOffer,
    Offer(versions::Error),
    Cell(cell_feed::Error),
    IncompleteCell(usize),
}

#[derive(Debug, PartialEq, Eq)]
struct Replay {
    version: u16,
    cells: usize,
    consumed: usize,
    peak_buffered: usize,
}

/// For these authored fixtures, offer_storage is sized to the known initial
/// record. All framing validation stays with the existing readers.
fn replay<'a>(
    mut reads: impl Iterator<Item = &'a [u8]>,
    offer_storage: &mut [u8],
    cell_storage: &mut [u8],
    mut visit: impl FnMut(&Negotiated, FedCell<'_>),
) -> Result<Replay, Error> {
    let mut offer_tail = &mut *offer_storage;
    let mut unread = &[][..];
    while !offer_tail.is_empty() {
        if unread.is_empty() {
            unread = reads.next().ok_or(Error::IncompleteOffer)?;
        }
        let count = offer_tail.len().min(unread.len());
        let (out, rest) = offer_tail.split_at_mut(count);
        let (prefix, suffix) = unread.split_at(count);
        out.copy_from_slice(prefix);
        offer_tail = rest;
        unread = suffix;
    }

    let link = Negotiated::from_initial(offer_storage).map_err(Error::Offer)?;
    let mut feed = CellFeed::new(&link, cell_storage);
    let mut report = Replay {
        version: link.version(),
        consumed: offer_storage.len(),
        cells: 0,
        peak_buffered: 0,
    };
    for mut read in core::iter::once(unread).chain(reads) {
        while !read.is_empty() {
            let count = read.len().min(feed.remaining_capacity());
            if count == 0 {
                return Err(Error::Cell(cell_feed::Error::ReadLimit));
            }
            let (prefix, suffix) = read.split_at(count);
            feed.append(prefix).map_err(Error::Cell)?;
            read = suffix;
            report.peak_buffered = report.peak_buffered.max(feed.unread().len());
            while let Some(cell) = feed.next_cell().map_err(Error::Cell)? {
                report.consumed += cell.encoded.len();
                report.cells += 1;
                visit(&link, cell);
            }
        }
    }
    if !feed.unread().is_empty() {
        return Err(Error::IncompleteCell(feed.unread().len()));
    }
    Ok(report)
}

fn netinfo_frame() -> [u8; FIXED_LEN] {
    let mut frame = [0; FIXED_LEN];
    frame[..22].copy_from_slice(&[
        0, 0, 0, 0, 8, 0, 0, 0, 0, 4, 4, 192, 0, 2, 4, 1, 4, 4, 198, 51, 100, 7,
    ]);
    frame
}

fn padding_start_frame() -> [u8; FIXED_LEN] {
    let mut frame = [0; FIXED_LEN];
    frame[..11].copy_from_slice(&[0, 0, 0, 0, 12, 0, 2, 0x05, 0xdc, 0x25, 0x1c]);
    frame
}

#[test]
fn ordinary_link_transcripts_keep_exact_order_across_chunkings() {
    let netinfo = netinfo_frame();
    let padding = padding_start_frame();
    // Padding negotiation is modeled only on link v5. VPADDING is just
    // a variable-width cell, and is present in both fixture transcripts.
    let v4 = [0, 0, 7, 0, 2, 0, 4];
    let v5 = versions::initial_offer();
    let v4_cells: &[&[u8]] = &[&netinfo, &VPADDING];
    let v5_cells: &[&[u8]] = &[&netinfo, &VPADDING, &padding];
    for (version, offer, expected) in [(4, &v4[..], v4_cells), (5, &v5[..], v5_cells)] {
        let mut transcript = [0; 9 + 2 * FIXED_LEN + VPADDING.len()];
        transcript[..offer.len()].copy_from_slice(offer);
        let mut end = offer.len();
        for encoded in expected {
            transcript[end..end + encoded.len()].copy_from_slice(encoded);
            end += encoded.len();
        }
        let transcript = &transcript[..end];

        let check = |reads: &mut dyn Iterator<Item = &[u8]>| {
            let mut offer_buffer = [0; 9];
            // Deliberately smaller than the coalesced transcript.
            let mut storage = [0; FIXED_LEN];
            let mut seen = 0;
            let report = replay(
                reads,
                &mut offer_buffer[..offer.len()],
                &mut storage,
                |link, cell| {
                    assert_eq!(cell.encoded, expected[seen]);
                    assert_eq!(cell.frame.circuit_id, 0);
                    match cell.frame.command {
                        8 => {
                            let info = netinfo::inspect(cell.encoded).unwrap();
                            assert_eq!(info.timestamp, 0);
                            assert_eq!(
                                info.other_address,
                                Some(Ipv4Addr::new(192, 0, 2, 4).into())
                            );
                            assert!(
                                info.my_addresses()
                                    .eq([IpAddr::from(Ipv4Addr::new(198, 51, 100, 7))])
                            );
                        }
                        128 => assert_eq!(cell.frame.body, &[0, 0]),
                        12 => assert_eq!(
                            padding_negotiate_frame::inspect(link, cell.encoded),
                            Ok(UnverifiedPaddingRequest::Start {
                                low_ms: 1500,
                                high_ms: 9500,
                            })
                        ),
                        command => panic!("unexpected fixture command {command}"),
                    }
                    seen += 1;
                },
            )
            .unwrap();
            assert_eq!(seen, expected.len());
            assert_eq!(
                report,
                Replay {
                    version,
                    cells: expected.len(),
                    consumed: transcript.len(),
                    peak_buffered: FIXED_LEN,
                }
            );
        };

        // Includes a single coalesced read, every two-read cut and byte reads.
        for cut in 0..=transcript.len() {
            let (prefix, suffix) = transcript.split_at(cut);
            check(&mut [prefix, suffix].into_iter());
        }
        check(&mut transcript.chunks(1));
    }
}

#[test]
fn replay_distinguishes_incomplete_offer_cell_and_storage_limit() {
    let offer = versions::initial_offer();
    let netinfo = netinfo_frame();
    let mut initial = [0; 9];
    let mut storage = [0; FIXED_LEN];
    assert_eq!(
        replay(
            [&offer[..8]].into_iter(),
            &mut initial,
            &mut storage,
            |_, _| { panic!("incomplete offer exposed a negotiated cell") }
        ),
        Err(Error::IncompleteOffer),
    );

    // Complete NETINFO followed by an ordinary variable cell missing one byte.
    let mut count = 0;
    assert_eq!(
        replay(
            [&offer[..], &netinfo[..], &VPADDING[..8]].into_iter(),
            &mut initial,
            &mut storage,
            |_, cell| {
                assert_eq!(cell.encoded, &netinfo);
                count += 1;
            },
        ),
        Err(Error::IncompleteCell(8)),
    );
    assert_eq!(count, 1);

    assert_eq!(
        replay(
            [&offer[..], &netinfo[..]].into_iter(),
            &mut initial,
            &mut storage[..FIXED_LEN - 1],
            |_, _| panic!("limited storage exposed a partial cell"),
        ),
        Err(Error::Cell(cell_feed::Error::ReadLimit)),
    );
}
