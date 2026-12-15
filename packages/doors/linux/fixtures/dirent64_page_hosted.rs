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
