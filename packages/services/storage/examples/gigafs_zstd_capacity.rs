//! Opt-in synthetic GigaFS record check. No Storage or HTTP dispatch is used.
#![no_std]

use mrml_storage::{DecodeRecordError, decode_exact_record};
use mrml_zstd_core::{DecodeIntoError, decode_into};

// Content size 16: an eight-byte raw block followed by an eight-byte RLE block.
const FRAME: &[u8] = b"\x28\xb5\x2f\xfd\x20\x10\x40\x00\x00abcdefgh\x43\x00\x00Z";
const RECORD: &[u8; 16] = b"abcdefghZZZZZZZZ";

// The empty probe examines the entire immutable frame without exposing the
// caller's output. The second walk can write only after the capacity check.
fn decode_record(frame: &[u8], output: &mut [u8]) -> Result<usize, DecodeIntoError> {
    match decode_into(frame, &mut []) {
        Ok(0) => Ok(0),
        Ok(_) => unreachable!("empty probe cannot decode a nonempty record"),
        Err(DecodeIntoError::OutputTooSmall(needed)) if needed <= output.len() as u64 => {
            decode_into(frame, output)
        }
        Err(error) => Err(error),
    }
}

pub fn check_multiblock_record() {
    let mut exact = [0xff; 16];
    assert_eq!(decode_record(FRAME, &mut exact), Ok(16));
    assert_eq!(&exact, RECORD);

    let mut one_short = [0xff; 15];
    assert_eq!(
        decode_record(FRAME, &mut one_short),
        Err(DecodeIntoError::OutputTooSmall(16))
    );
    assert_eq!(one_short, [0xff; 15]);
}

pub fn check_caller_owned_staging() {
    let mut exact = [0xff; 16];
    let mut staging = [0xa5; 18];
    assert_eq!(decode_exact_record(FRAME, &mut exact, &mut staging, decode_into), Ok(()));
    assert_eq!(&exact, RECORD);
    assert_eq!(&staging[..16], &[0; 16]);
    assert_eq!(&staging[16..], &[0xa5; 2]);

    // Reuse the longer record's scratch for a distinct, shorter raw frame.
    const SECOND_FRAME: &[u8] = b"\x28\xb5\x2f\xfd\x20\x08\x41\x00\x00portable";
    let mut second = [0xff; 8];
    assert_eq!(
        decode_exact_record(SECOND_FRAME, &mut second, &mut staging, |input, scratch| {
            assert_eq!(scratch, &[0; 8]);
            decode_into(input, scratch)
        }),
        Ok(())
    );
    assert_eq!(&second, b"portable");
    assert_eq!(&exact, RECORD);
    assert_eq!(&staging[..16], &[0; 16]);
    assert_eq!(&staging[16..], &[0xa5; 2]);

    let mut untouched = [0xff; 16];
    let truncated = &FRAME[..FRAME.len() - 1];
    assert_eq!(
        decode_exact_record(truncated, &mut untouched, &mut staging, |input, scratch| {
            let result = decode_into(input, scratch);
            assert_eq!(&scratch[..8], b"abcdefgh");
            result
        }),
        Err(DecodeRecordError::Decode(DecodeIntoError::Frame(
            mrml_zstd_core::Error::Truncated
        )))
    );
    assert_eq!(&staging[..16], &[0; 16]);
    assert_eq!(&staging[16..], &[0xa5; 2]);
    assert_eq!(untouched, [0xff; 16]);

    staging[..16].fill(0x5a);
    let saved = staging;
    assert_eq!(
        decode_exact_record(FRAME, &mut untouched, &mut staging[..15], |_, _| -> Result<usize, ()> {
            panic!("insufficient scratch must be rejected before decoding")
        }),
        Err(DecodeRecordError::ScratchTooSmall { required: 16 })
    );

    assert_eq!(staging, saved);
    assert_eq!(untouched, [0xff; 16]);

    // A format-independent caller may select a plain byte-copy decoder.
    let plain_copy = |input: &[u8], staging: &mut [u8]| {
        staging[..input.len()].copy_from_slice(input);
        Ok::<usize, ()>(input.len())
    };
    assert_eq!(
        decode_exact_record(b"short", &mut untouched, &mut staging, plain_copy),
        Err(DecodeRecordError::LengthMismatch { actual: 5 })
    );
    assert_eq!(untouched, [0xff; 16]);
    assert_eq!(&staging[..16], &[0; 16]);
    assert_eq!(&staging[16..], &[0xa5; 2]);
    assert_eq!(decode_exact_record(RECORD, &mut untouched, &mut staging, plain_copy), Ok(()));
    assert_eq!(&untouched, RECORD);
    assert_eq!(&staging[..16], &[0; 16]);
    assert_eq!(&staging[16..], &[0xa5; 2]);
}

#[cfg(any(unix, windows))]
extern crate std;

#[cfg(any(unix, windows))]
fn main() {
    use mrml_zstd_core::{HttpEncodingProfile, encode_http};

    let record = [b'A'; 16];
    let frame = encode_http(&record, HttpEncodingProfile::BoundedRawRleV1).unwrap();
    let mut exact = [0xff; 16];
    assert_eq!(decode_record(&frame, &mut exact), Ok(16));
    assert_eq!(exact, record);
    check_multiblock_record();
    check_caller_owned_staging();
    std::println!("synthetic in-memory compression fixture: exact capacity, short scratch, partial-decode refusal, and back-to-back reuse passed");
}
