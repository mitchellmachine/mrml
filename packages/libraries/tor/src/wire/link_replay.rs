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
    Netinfo(netinfo::Error),
    IncompleteCell(usize),
}

/// Syntactic receive-side milestones in an authored fixture. A milestone grants
/// no channel authority and carries no claimed identity or address.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum SetupProgress {
    AwaitingVersions,
    FramingNegotiated(u16),
    NetinfoObserved(u16),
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
    mut observe: impl FnMut(SetupProgress),
    mut visit: impl FnMut(&Negotiated, FedCell<'_>),
) -> Result<Replay, Error> {
    observe(SetupProgress::AwaitingVersions);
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
    observe(SetupProgress::FramingNegotiated(link.version()));
    let mut netinfo_seen = false;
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
                if !netinfo_seen && cell.frame.command == 8 {
                    netinfo::inspect(cell.encoded).map_err(Error::Netinfo)?;
                    netinfo_seen = true;
                    observe(SetupProgress::NetinfoObserved(link.version()));
                }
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
fn single_append_preserves_two_adjacent_fixed_cells() {
    let link = Negotiated::from_initial(&versions::initial_offer()).unwrap();
    let netinfo = netinfo_frame();
    let padding = padding_start_frame();
    let mut read = [0; 2 * FIXED_LEN];
    read[..FIXED_LEN].copy_from_slice(&netinfo);
    read[FIXED_LEN..].copy_from_slice(&padding);

    let mut storage = [0; 2 * FIXED_LEN];
    let mut feed = CellFeed::new(&link, &mut storage);
    feed.append(&read).unwrap();
    assert_eq!(feed.remaining_capacity(), 0);

    let first = feed.next_cell().unwrap().unwrap();
    assert_eq!(first.encoded, &netinfo);
    assert_eq!(
        netinfo::inspect(first.encoded).unwrap().other_address,
        Some(Ipv4Addr::new(192, 0, 2, 4).into())
    );
    assert_eq!(feed.unread(), &padding);
    assert_eq!(feed.remaining_capacity(), FIXED_LEN);

    let second = feed.next_cell().unwrap().unwrap();
    assert_eq!(second.encoded, &padding);
    assert_eq!(
        padding_negotiate_frame::inspect(&link, second.encoded),
        Ok(UnverifiedPaddingRequest::Start {
            low_ms: 1500,
            high_ms: 9500,
        })
    );
    assert!(feed.unread().is_empty());
    assert!(feed.next_cell().unwrap().is_none());
    assert_eq!(feed.remaining_capacity(), read.len());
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
                |_| {},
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
            |_| {},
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
            |_| {},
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
            |_| {},
            |_, _| panic!("limited storage exposed a partial cell"),
        ),
        Err(Error::Cell(cell_feed::Error::ReadLimit)),
    );
}

#[test]
fn setup_progress_tracks_partial_and_coalesced_reads() {
    use core::cell::Cell;

    let v4 = [0, 0, 7, 0, 2, 0, 4];
    let v5 = versions::initial_offer();
    let netinfo = netinfo_frame();
    let later_versions = [0, 0, 0, 0, 7, 0, 2, 0, 5];
    let netinfo_split = 13;
    for (version, offer) in [(4, &v4[..]), (5, &v5[..])] {
        let (first, last) = offer.split_at(offer.len() - 1);
        let mut combined = [0; 1 + VPADDING.len() + 9 + 13];
        combined[0] = last[0];
        combined[1..10].copy_from_slice(&VPADDING);
        combined[10..19].copy_from_slice(&later_versions);
        combined[19..].copy_from_slice(&netinfo[..netinfo_split]);

        let current = Cell::new(None);
        let events = Cell::new(0);
        let checkpoints = [
            SetupProgress::AwaitingVersions,
            SetupProgress::AwaitingVersions,
            SetupProgress::FramingNegotiated(version),
        ];
        let reads = [first, &combined, &netinfo[netinfo_split..]]
            .into_iter()
            .enumerate()
            .map(|(index, read)| {
                assert_eq!(current.get(), Some(checkpoints[index]));
                read
            });
        let mut offer_buffer = [0; 9];
        let mut storage = [0; FIXED_LEN];
        let mut commands = [0; 3];
        let mut cells = 0;
        let report = replay(
            reads,
            &mut offer_buffer[..offer.len()],
            &mut storage,
            |progress| {
                assert_eq!(
                    progress,
                    [
                        SetupProgress::AwaitingVersions,
                        SetupProgress::FramingNegotiated(version),
                        SetupProgress::NetinfoObserved(version),
                    ][events.get()]
                );
                events.set(events.get() + 1);
                current.set(Some(progress));
            },
            |link, cell| {
                assert_eq!(link.version(), version);
                commands[cells] = cell.frame.command;
                cells += 1;
            },
        )
        .unwrap();
        assert_eq!(report.cells, 3);
        assert_eq!(commands, [128, 7, 8]);
        assert_eq!(events.get(), 3);
        assert_eq!(current.get(), Some(SetupProgress::NetinfoObserved(version)));
    }
}

#[test]
fn netinfo_cannot_precede_versions_in_setup_progress() {
    let netinfo = netinfo_frame();
    let mut offer_buffer = [0; 7];
    let mut storage = [0; FIXED_LEN];
    let mut count = 0;
    assert_eq!(
        replay(
            [&netinfo[..]].into_iter(),
            &mut offer_buffer,
            &mut storage,
            |progress| {
                assert_eq!(progress, SetupProgress::AwaitingVersions);
                count += 1;
            },
            |_, _| panic!("NETINFO was delivered before link framing was selected"),
        ),
        Err(Error::Offer(versions::Error::Malformed)),
    );
    assert_eq!(count, 1);
}

#[test]
fn responder_flight_retains_complete_records_across_read_boundaries() {
    use super::{auth_challenge, certs};
    use core::cell::Cell;

    // The certificate payloads are opaque fixture bytes. Completing this
    // transcript supplies framing observations, never peer authentication.
    const CERTS: [u8; 19] = [
        0, 0, 0, 0, 129, 0, 12, 2, 4, 0, 2, 0x11, 0x12, 5, 0, 3, 0x21, 0x22, 0x23,
    ];
    let mut challenge = [0x36; 43];
    challenge[..7].copy_from_slice(&[0, 0, 0, 0, 130, 0, 36]);
    challenge[39..].copy_from_slice(&[0, 1, 0, 3]);
    let netinfo = netinfo_frame();

    let v4 = [0, 0, 7, 0, 2, 0, 4];
    let v5 = versions::initial_offer();
    for (version, offer) in [(4, &v4[..]), (5, &v5[..])] {
        let certs_start = offer.len() + VPADDING.len();
        let challenge_start = certs_start + CERTS.len();
        let netinfo_start = challenge_start + challenge.len();
        let end = netinfo_start + netinfo.len();
        let mut bytes = [0; 9 + VPADDING.len() + CERTS.len() + 43 + FIXED_LEN];
        bytes[..offer.len()].copy_from_slice(offer);
        bytes[offer.len()..certs_start].copy_from_slice(&VPADDING);
        bytes[certs_start..challenge_start].copy_from_slice(&CERTS);
        bytes[challenge_start..netinfo_start].copy_from_slice(&challenge);
        bytes[netinfo_start..end].copy_from_slice(&netinfo);

        let expected_frames: &[&[u8]] = &[&VPADDING, &CERTS, &challenge, &netinfo];
        // Cross a VERSIONS boundary, the CERTS length, the challenge data,
        // and the NETINFO address. Several reads also finish the prior cell.
        let cuts = [
            offer.len() - 1,
            certs_start + 6,
            challenge_start + 20,
            netinfo_start + 13,
        ];
        let fragmented = [
            &bytes[..cuts[0]],
            &bytes[cuts[0]..cuts[1]],
            &bytes[cuts[1]..cuts[2]],
            &bytes[cuts[2]..cuts[3]],
            &bytes[cuts[3]..end],
        ];
        let coalesced = [&bytes[..end]];
        for (reads, seen_before_read) in [
            (&fragmented[..], &[0, 0, 1, 2, 3][..]),
            (&coalesced[..], &[0][..]),
        ] {
            let visits = Cell::new(0);
            let milestones = Cell::new(0);
            let expected_progress = [
                SetupProgress::AwaitingVersions,
                SetupProgress::FramingNegotiated(version),
                SetupProgress::NetinfoObserved(version),
            ];
            let reads = reads
                .iter()
                .copied()
                .zip(seen_before_read)
                .map(|(read, seen)| {
                    assert_eq!(visits.get(), *seen);
                    assert!(milestones.get() < expected_progress.len());
                    read
                });
            let mut initial = [0; 9];
            let mut storage = [0; FIXED_LEN];
            let report = replay(
                reads,
                &mut initial[..offer.len()],
                &mut storage,
                |event| {
                    let index = milestones.get();
                    assert_eq!(event, expected_progress[index]);
                    if event == SetupProgress::NetinfoObserved(version) {
                        assert_eq!(visits.get(), 3);
                    }
                    milestones.set(index + 1);
                },
                |link, cell| {
                    let index = visits.get();
                    assert_eq!(link.version(), version);
                    assert_eq!(cell.encoded, expected_frames[index]);
                    match cell.frame.command {
                        128 => {}
                        129 => {
                            let unverified = certs::select(cell.encoded).unwrap();
                            assert_eq!(unverified.identity_to_signing, &[0x11, 0x12]);
                            assert_eq!(unverified.signing_to_tls, &[0x21, 0x22, 0x23]);
                        }
                        130 => {
                            let unverified = auth_challenge::inspect(cell.encoded).unwrap();
                            assert_eq!(unverified.challenge, &[0x36; 32]);
                            assert!(unverified.methods().eq([3]));
                        }
                        8 => assert_eq!(
                            netinfo::inspect(cell.encoded).unwrap().other_address,
                            Some(Ipv4Addr::new(192, 0, 2, 4).into())
                        ),
                        _ => panic!("unexpected cell in the fixture flight"),
                    }
                    visits.set(index + 1);
                },
            )
            .unwrap();
            assert_eq!(milestones.get(), expected_progress.len());
            assert_eq!(visits.get(), expected_frames.len());
            assert_eq!(report.cells, expected_frames.len());
            assert_eq!(report.consumed, end);
        }
    }
}
