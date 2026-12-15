//! Hosted composition of admitted directory pages and the record writer.

#![forbid(unsafe_code)]

use mrml_doors_linux::directory::DirectoryListing;
use mrml_doors_linux::dirent::{Dirent64WriteError, write_record};

#[test]
fn writes_one_record_per_page_and_retries_the_same_cursor_after_a_short_buffer() {
    let entries: [(u64, i64, u8, &[u8]); 2] = [(42, 16, 8, b"beta"), (43, 32, 4, b"alpha")];
    let mut listing = DirectoryListing::default();
    let mut calls = 0;
    let mut provide_record = |cursor: Option<&usize>, output: &mut [u8]| {
        calls += 1;
        let index = cursor.copied().unwrap_or(0);
        let (inode, stream_position, file_type, name) = entries[index];
        let written = write_record(output, inode, stream_position, file_type, name)?;
        let next = index + 1;
        Ok((written, (next < entries.len()).then_some(next)))
    };

    let mut output = [0xa5; 32];
    assert_eq!(listing.read_page(&mut output, &mut provide_record), Ok(24));
    let first = [
        42, 0, 0, 0, 0, 0, 0, 0, // inode
        16, 0, 0, 0, 0, 0, 0, 0, // stream position
        24, 0, 8, b'b', b'e', b't', b'a', 0, // length, type, name, NUL
    ];
    assert_eq!(&output[..24], &first);
    assert_eq!(&output[24..], &[0xa5; 8]);

    output.fill(0xa5);
    assert_eq!(
        listing.read_page(&mut output[..31], &mut provide_record),
        Err(Dirent64WriteError::DestinationTooShort)
    );
    assert_eq!(output, [0xa5; 32]);

    assert_eq!(listing.read_page(&mut output, &mut provide_record), Ok(32));
    let last = [
        43, 0, 0, 0, 0, 0, 0, 0, // inode
        32, 0, 0, 0, 0, 0, 0, 0, // stream position
        32, 0, 4, b'a', b'l', b'p', b'h', b'a', // length, type, name
        0, 0, 0, 0, 0, 0, 0, 0, // terminator and padding
    ];
    assert_eq!(output, last);

    output.fill(0xa5);
    assert_eq!(listing.read_page(&mut output, &mut provide_record), Ok(0));
    assert_eq!(output, [0xa5; 32]);
    assert_eq!(calls, 3);
}
