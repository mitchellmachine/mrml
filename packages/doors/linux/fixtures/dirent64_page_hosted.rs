//! Hosted control for committing complete records across directory pages.

#![forbid(unsafe_code)]

use core::convert::Infallible;
use mrml_doors_linux::directory::{DirectoryListing, Dirent64Page, Dirent64PageEnd};
use mrml_doors_linux::dirent::Dirent64Entry;

#[test]
fn fills_a_page_with_complete_records_then_retries_the_pending_row() {
    let entries: [(u64, i64, u8, &[u8]); 3] = [
        (41, 16, 8, b"a"),
        (42, 32, 8, b"beta"),
        (43, 48, 4, b"gamma"),
    ];
    let mut listing = DirectoryListing::default();
    let mut calls = 0;
    let mut provide_entry = |cursor: Option<&usize>| {
        assert_eq!(cursor.copied(), [None, Some(1), Some(2), Some(2)][calls]);
        calls += 1;
        let index = cursor.copied().unwrap_or(0);
        let (inode, stream_position, file_type, name) = entries[index];
        let entry = Dirent64Entry { inode, stream_position, file_type, name };
        let next = index + 1;
        Ok::<_, Infallible>(Some((entry, (next < entries.len()).then_some(next))))
    };

    let mut output = [0xa5; 64];
    let first_page = listing.read_dirent64_page(&mut output, &mut provide_entry);
    assert_eq!(
        first_page,
        Dirent64Page { bytes_written: 48, end: Dirent64PageEnd::BufferFull }
    );
    let first = [
        41, 0, 0, 0, 0, 0, 0, 0,
        16, 0, 0, 0, 0, 0, 0, 0,
        24, 0, 8, b'a', 0, 0, 0, 0,
    ];
    let second = [
        42, 0, 0, 0, 0, 0, 0, 0,
        32, 0, 0, 0, 0, 0, 0, 0,
        24, 0, 8, b'b', b'e', b't', b'a', 0,
    ];
    assert_eq!(&output[..24], &first);
    assert_eq!(&output[24..48], &second);
    assert_eq!(&output[48..], &[0xa5; 16]);

    let mut tail = [0xa5; 32];
    let last_page = listing.read_dirent64_page(&mut tail, &mut provide_entry);
    assert_eq!(
        last_page,
        Dirent64Page { bytes_written: 32, end: Dirent64PageEnd::Exhausted }
    );
    let last = [
        43, 0, 0, 0, 0, 0, 0, 0,
        48, 0, 0, 0, 0, 0, 0, 0,
        32, 0, 4, b'g', b'a', b'm', b'm', b'a',
        0, 0, 0, 0, 0, 0, 0, 0,
    ];
    assert_eq!(tail, last);

    tail.fill(0xa5);
    let eof = listing.read_dirent64_page(&mut tail, &mut provide_entry);
    assert_eq!(eof, Dirent64Page { bytes_written: 0, end: Dirent64PageEnd::Exhausted });
    assert_eq!(tail, [0xa5; 32]);
    assert_eq!(calls, 4);
}

#[test]
fn paused_directory_page_keeps_its_prefix_and_retries_after_peer_eof() {
    #[derive(Debug, Eq, PartialEq)]
    struct ProviderNotReady;

    const FIRST: [u8; 24] = [
        1, 0, 0, 0, 0, 0, 0, 0, 16, 0, 0, 0, 0, 0, 0, 0, 24, 0, 8, b'a', 0, 0, 0, 0,
    ];
    const LAST: [u8; 24] = [
        2, 0, 0, 0, 0, 0, 0, 0, 32, 0, 0, 0, 0, 0, 0, 0, 24, 0, 8, b'b', 0, 0, 0, 0,
    ];
    const PEER: [u8; 24] = [
        3, 0, 0, 0, 0, 0, 0, 0, 48, 0, 0, 0, 0, 0, 0, 0, 24, 0, 4, b'p', 0, 0, 0, 0,
    ];
    let mut listing = DirectoryListing::default();
    let mut peer = DirectoryListing::<usize>::default();
    let mut page = [0xa5; 50];
    let first = listing.read_dirent64_page(&mut page[1..49], |cursor| match cursor {
        None => Ok(Some((
            Dirent64Entry {
                inode: 1,
                stream_position: 16,
                file_type: 8,
                name: b"a",
            },
            Some(1),
        ))),
        Some(&1) => Err(ProviderNotReady),
        _ => panic!("unexpected continuation"),
    });
    assert_eq!(
        first,
        Dirent64Page {
            bytes_written: 24,
            end: Dirent64PageEnd::ProviderError(ProviderNotReady)
        }
    );
    assert_eq!(page[0], 0xa5);
    assert_eq!(page[1..25], FIRST);
    assert_eq!(page[25..], [0xa5; 25]);

    let mut peer_page = [0x5a; 25];
    let peer_result = peer.read_dirent64_page(&mut peer_page, |cursor| {
        assert_eq!(cursor, None);
        Ok::<_, Infallible>(Some((
            Dirent64Entry {
                inode: 3,
                stream_position: 48,
                file_type: 4,
                name: b"p",
            },
            None,
        )))
    });
    assert_eq!(
        peer_result,
        Dirent64Page {
            bytes_written: 24,
            end: Dirent64PageEnd::Exhausted
        }
    );
    assert_eq!(peer_page[..24], PEER);
    assert_eq!(peer_page[24], 0x5a);

    let mut retry = [0xa5; 25];
    let paused = listing.read_dirent64_page(&mut retry, |cursor| {
        assert_eq!(cursor, Some(&1));
        Err::<Option<(Dirent64Entry<&[u8]>, Option<usize>)>, _>(ProviderNotReady)
    });
    assert_eq!(
        paused,
        Dirent64Page {
            bytes_written: 0,
            end: Dirent64PageEnd::ProviderError(ProviderNotReady)
        }
    );
    assert_eq!(retry, [0xa5; 25]);
    let resumed = listing.read_dirent64_page(&mut retry, |cursor| {
        assert_eq!(cursor, Some(&1));
        Ok::<_, Infallible>(Some((
            Dirent64Entry {
                inode: 2,
                stream_position: 32,
                file_type: 8,
                name: b"b",
            },
            None,
        )))
    });
    assert_eq!(
        resumed,
        Dirent64Page {
            bytes_written: 24,
            end: Dirent64PageEnd::Exhausted
        }
    );
    assert_eq!(retry[..24], LAST);
    assert_eq!(retry[24], 0xa5);
    assert_eq!(page[1..25], FIRST);
    assert_eq!(peer_page[..24], PEER);
}

#[test]
fn empty_and_exact_directory_pages_do_not_poll_a_saved_cursor() {
    let mut listing = DirectoryListing::<usize>::default();
    let mut output = [0xa5; 25];
    let must_not_poll =
        |_: Option<&usize>| -> Result<Option<(Dirent64Entry<&[u8]>, Option<usize>)>, Infallible> {
            panic!("no capacity or already exhausted")
        };
    let full = Dirent64Page {
        bytes_written: 0,
        end: Dirent64PageEnd::BufferFull,
    };
    assert_eq!(
        listing.read_dirent64_page(&mut output[..0], must_not_poll),
        full
    );
    assert_eq!(output, [0xa5; 25]);

    let page = listing.read_dirent64_page(&mut output[..24], |cursor| {
        assert_eq!(cursor, None);
        Ok::<_, Infallible>(Some((
            Dirent64Entry {
                inode: 7,
                stream_position: 16,
                file_type: 8,
                name: b"x",
            },
            Some(1),
        )))
    });
    assert_eq!(
        page,
        Dirent64Page {
            bytes_written: 24,
            end: Dirent64PageEnd::BufferFull
        }
    );
    assert_eq!(output[24], 0xa5);
    let previous = output;
    assert_eq!(
        listing.read_dirent64_page(&mut output[..0], must_not_poll),
        full
    );
    assert_eq!(output, previous);

    let eof = listing.read_dirent64_page(&mut output, |cursor| {
        assert_eq!(cursor, Some(&1));
        Ok::<Option<(Dirent64Entry<&[u8]>, Option<usize>)>, Infallible>(None)
    });
    assert_eq!(
        eof,
        Dirent64Page {
            bytes_written: 0,
            end: Dirent64PageEnd::Exhausted
        }
    );
    assert_eq!(output, previous);
    assert_eq!(
        listing.read_dirent64_page(&mut output[..0], must_not_poll),
        eof
    );
    assert_eq!(listing.read_dirent64_page(&mut output, must_not_poll), eof);
    assert_eq!(output, previous);
}

#[test]
fn exact_multi_record_page_resumes_in_a_fresh_buffer() {
    // Provider cursors and record positions belong to different interfaces.
    let mut listing = DirectoryListing::<u8>::default();
    let mut first = [0xa5; 58];
    let page = listing.read_dirent64_page(&mut first[1..57], |cursor| {
        let (inode, stream_position, name, next): (u64, i64, &[u8], u8) = match cursor {
            None => (1, 291, b"a", 7),
            Some(&7) => (2, 17, b"gamma", 42),
            _ => panic!("exact fill must stop before polling the saved cursor"),
        };
        Ok::<_, Infallible>(Some((
            Dirent64Entry {
                inode,
                stream_position,
                file_type: 8,
                name,
            },
            Some(next),
        )))
    });
    assert_eq!(
        page,
        Dirent64Page {
            bytes_written: 56,
            end: Dirent64PageEnd::BufferFull,
        }
    );
    assert_eq!(first[0], 0xa5);
    assert_eq!(first[57], 0xa5);
    assert_eq!(
        &first[1..25],
        &[1, 0, 0, 0, 0, 0, 0, 0, 35, 1, 0, 0, 0, 0, 0, 0, 24, 0, 8, b'a', 0, 0, 0, 0]
    );
    assert_eq!(
        &first[25..57],
        &[
            2, 0, 0, 0, 0, 0, 0, 0, 17, 0, 0, 0, 0, 0, 0, 0, 32, 0, 8, b'g', b'a', b'm', b'm',
            b'a', 0, 0, 0, 0, 0, 0, 0, 0,
        ]
    );

    let previous = first;
    let mut tail = [0x5a; 25];
    let page = listing.read_dirent64_page(&mut tail, |cursor| {
        assert_eq!(cursor, Some(&42));
        Ok::<_, Infallible>(Some((
            Dirent64Entry {
                inode: 3,
                stream_position: 99,
                file_type: 4,
                name: b"z",
            },
            None,
        )))
    });
    assert_eq!(
        page,
        Dirent64Page {
            bytes_written: 24,
            end: Dirent64PageEnd::Exhausted,
        }
    );
    assert_eq!(
        tail,
        [3, 0, 0, 0, 0, 0, 0, 0, 99, 0, 0, 0, 0, 0, 0, 0, 24, 0, 4, b'z', 0, 0, 0, 0, 0x5a]
    );
    assert_eq!(first, previous);
}
