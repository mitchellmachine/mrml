use crate::fse_table::State;
use crate::restricted_workspace::Workspace;
use crate::reverse_bits::ReverseBits;
use crate::sequence_command::read_command;
use crate::{inspect_frame, read_u24, DecodeIntoError, Error};

/// A validated output extent for the restricted one-command profile.
/// This interface deliberately has no destination borrow.
struct Prepared<'a> {
    literals: &'a [u8],
    literal_prefix: usize,
    match_offset: usize,
    match_length: usize,
    output_len: usize,
}

fn prepare<'a>(
    input: &'a [u8],
    capacity: usize,
    workspace: &mut Workspace<'_>,
) -> Result<Prepared<'a>, DecodeIntoError> {
    let info = inspect_frame(input)?;
    let unsupported = Error::UnsupportedCompressedBlock;
    let declared = info.content_size.ok_or(unsupported)?;
    if input[4] & 0x20 == 0 || info.checksum {
        return Err(unsupported.into());
    }
    let header = read_u24(input, info.header_bytes)?;
    if header & 7 != 5 {
        return Err(unsupported.into());
    }
    let payload_len = (header >> 3) as usize;
    if payload_len > 128 * 1024 || declared > 128 * 1024 {
        return Err(Error::BlockTooLarge.into());
    }
    let start = info.header_bytes + 3;
    let end = start.checked_add(payload_len).ok_or(Error::Truncated)?;
    let block = input.get(start..end).ok_or(Error::Truncated)?;
    if end != input.len() {
        return Err(Error::TrailingData.into());
    }

    // Restrict admission to the one-byte raw literal header.
    let first = *block.first().ok_or(Error::Truncated)?;
    if first & 7 != 0 {
        return Err(unsupported.into());
    }
    let literal_end = 1 + (first >> 3) as usize;
    let literals = block.get(1..literal_end).ok_or(Error::Truncated)?;
    let sequences = block.get(literal_end..).ok_or(Error::Truncated)?;
    let [1, 0, stream @ ..] = sequences else {
        return Err(unsupported.into());
    };
    let [literal_table, offset_table, match_table] = workspace.predefined()?;
    let mut bits = ReverseBits::new(stream)?;
    let literal_state = State::new(literal_table, &mut bits)?;
    let offset_state = State::new(offset_table, &mut bits)?;
    let match_state = State::new(match_table, &mut bits)?;
    let command = read_command(
        literal_state.entry(literal_table),
        offset_state.entry(offset_table),
        match_state.entry(match_table),
        &mut bits,
        &mut [1, 4, 8],
    )?;
    if bits.remaining() != 0 || command.literals as usize > literals.len() {
        return Err(Error::InvalidSequencesSection.into());
    }
    let literal_prefix = command.literals as usize;
    let match_offset = command.offset as usize;
    let match_length = command.length as usize;
    if match_offset == 0 || match_offset > literal_prefix {
        return Err(Error::InvalidOffset.into());
    }
    let output_len = literals.len().checked_add(match_length).ok_or(Error::BlockTooLarge)?;
    if output_len as u64 != declared {
        return Err(Error::ContentSizeMismatch.into());
    }
    if output_len > capacity {
        return Err(DecodeIntoError::OutputTooSmall(output_len as u64));
    }
    Ok(Prepared { literals, literal_prefix, match_offset, match_length, output_len })
}

#[test]
fn stock_type2_preflight_reports_exact_extent() {
    let frame = [
        0x28, 0xb5, 0x2f, 0xfd, 0x60, 0x00, 0x00, 0xbd, 0x00, 0x00, 0x80, 0x7a, 0x73, 0x74,
        0x64, 0x2d, 0x70, 0x6f, 0x72, 0x74, 0x61, 0x62, 0x6c, 0x65, 0x2d, 0x30, 0x31, 0x01,
        0x00, 0xda, 0x43, 0xcd, 0x25,
    ];
    let mut entries = [crate::fse_table::Entry::default(); 160];
    let mut symbols = [0; 64];
    let mut counters = [0; 53];
    let mut workspace = Workspace::new(&mut entries, &mut symbols, &mut counters);
    let plan = prepare(&frame, 256, &mut workspace).unwrap();
    assert_eq!(plan.literals, b"zstd-portable-01");
    assert_eq!((plan.literal_prefix, plan.match_offset, plan.match_length, plan.output_len), (16, 16, 240, 256));
    assert!(matches!(prepare(&frame, 255, &mut workspace), Err(DecodeIntoError::OutputTooSmall(256))));
}
