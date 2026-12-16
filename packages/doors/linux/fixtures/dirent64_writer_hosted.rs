//! Hosted check for writing one caller-supplied Linux directory record.

#![forbid(unsafe_code)]

use mrml_doors_linux::dirent::{Dirent64WriteError, write_record};

#[test]
fn writes_dirent64_fields_and_zeroes_only_the_record_padding() {
    let mut output = [0xa5; 36];
    let inode = 0x0102_0304_0506_0708;
    let stream_position = 0x1011_1213_1415_1617;

    assert_eq!(
        write_record(&mut output[..31], inode, stream_position, 8, b"alpha"),
        Err(Dirent64WriteError::DestinationTooShort)
    );
    assert_eq!(output, [0xa5; 36]);

    assert_eq!(
        write_record(&mut output, inode, stream_position, 8, b"alpha"),
        Ok(32)
    );
    let expected = [
        0x08, 0x07, 0x06, 0x05, 0x04, 0x03, 0x02, 0x01, // inode
        0x17, 0x16, 0x15, 0x14, 0x13, 0x12, 0x11, 0x10, // stream position
        0x20, 0x00, 0x08, b'a', b'l', b'p', b'h', b'a', // length, type, name
        0, 0, 0, 0, 0, 0, 0, 0, // terminator and padding
    ];
    assert_eq!(&output[..32], &expected);
    assert_eq!(&output[32..], &[0xa5; 4]);
}

#[test]
fn writes_utf8_dirent64_names_by_byte_length() {
    let name = "caf\u{e9}";
    let mut destination = [0xa5; 34];
    assert_eq!(
        write_record(&mut destination[1..], 7, 19, 8, name.as_bytes()),
        Ok(32)
    );

    let record = &destination[1..33];
    assert_eq!(u16::from_le_bytes([record[16], record[17]]), 32);
    assert_eq!(&record[19..24], b"caf\xc3\xa9");
    assert_eq!(core::str::from_utf8(&record[19..24]), Ok(name));
    assert_eq!(record[24], 0);
    assert_eq!(&record[25..], &[0; 7]);
    assert_eq!(destination[0], 0xa5);
    assert_eq!(destination[33], 0xa5);
}
