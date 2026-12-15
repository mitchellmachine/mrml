//! Compile to metadata to check two ordinary Linux directory record layouts.

#![no_std]
#![forbid(unsafe_code)]

use mrml_doors_linux::dirent::Dirent64Layout;

const _: () = {
    assert!(Dirent64Layout::INODE_OFFSET == 0);
    assert!(Dirent64Layout::STREAM_POSITION_OFFSET == 8);
    assert!(Dirent64Layout::RECORD_LENGTH_OFFSET == 16);
    assert!(Dirent64Layout::FILE_TYPE_OFFSET == 18);
    assert!(Dirent64Layout::NAME_OFFSET == 19);
    assert!(Dirent64Layout::ALIGNMENT == 8);

    let Some(exact) = Dirent64Layout::for_name_len(b"beta".len()) else {
        panic!("expected an aligned directory record");
    };
    let name = exact.name_range();
    assert!(name.start == 19 && name.end == 23);
    assert!(exact.terminator_offset() == 23);
    assert!(exact.record_len() == 24);

    let Some(padded) = Dirent64Layout::for_name_len(b"alpha".len()) else {
        panic!("expected a directory record with padding");
    };
    let name = padded.name_range();
    assert!(name.start == 19 && name.end == 24);
    assert!(padded.terminator_offset() == 24);
    assert!(padded.record_len() == 32);
};
