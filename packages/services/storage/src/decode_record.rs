//! Transactional copy-out for decoder callbacks over caller-owned buffers.

/// A failure to produce the exact requested record.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DecodeRecordError<E> {
    ScratchTooSmall { required: usize },
    Decode(E),
    LengthMismatch { actual: usize },
}

/// Decode an entire record into a caller-owned destination.
///
/// The destination length is the required decoded length. If scratch is
/// shorter, the decoder is skipped. Otherwise the decoder receives immutable
/// input and exactly that many bytes of scratch. On success the decoder must
/// have written every byte of its reported output prefix.
///
/// The destination is changed only when the decoder succeeds and reports
/// exactly the required length. After a normal return from the decoder, the
/// used scratch prefix is filled with zeros, including on decoder error or
/// length mismatch. The unused suffix is untouched. If scratch is too short,
/// it is left entirely unchanged. These are ordinary buffer writes, with no
/// cleanup guarantee if the decoder panics. This function allocates nothing
/// and leaves input validation to the decoder.
pub fn decode_exact_record<E>(
    input: &[u8],
    output: &mut [u8],
    scratch: &mut [u8],
    decode: impl FnOnce(&[u8], &mut [u8]) -> Result<usize, E>,
) -> Result<(), DecodeRecordError<E>> {
    let required = output.len();
    let staging = scratch
        .get_mut(..required)
        .ok_or(DecodeRecordError::ScratchTooSmall { required })?;
    let result = match decode(input, staging) {
        Ok(actual) if actual == required => {
            output.copy_from_slice(staging);
            Ok(())
        }
        Ok(actual) => Err(DecodeRecordError::LengthMismatch { actual }),
        Err(error) => Err(DecodeRecordError::Decode(error)),
    };
    staging.fill(0);
    result
}
