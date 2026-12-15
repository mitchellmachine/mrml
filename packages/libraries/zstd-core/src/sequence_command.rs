use crate::fse_table::Entry;
use crate::reverse_bits::ReverseBits;
use crate::{Error, Result};

#[derive(Clone, Copy)]
pub(crate) struct Sequence {
    pub(crate) literals: u32,
    pub(crate) length: u32,
    pub(crate) offset: u32,
}

impl Sequence {
    #[allow(dead_code)] // Used by the block match finder after this staged codec gate.
    pub(crate) const fn new(literals: u32, length: u32, offset: u32) -> Self {
        Self {
            literals,
            length,
            offset,
        }
    }
}

pub(crate) fn read_command(
    literal_entry: Entry,
    offset_entry: Entry,
    match_entry: Entry,
    bits: &mut ReverseBits<'_>,
    offsets: &mut [u32; 3],
) -> Result<Sequence> {
    let (literal_base, literal_bits) = *LITERAL_LENGTHS
        .get(literal_entry.symbol as usize)
        .ok_or(Error::InvalidSequencesSection)?;
    let (match_base, match_bits) = *MATCH_LENGTHS
        .get(match_entry.symbol as usize)
        .ok_or(Error::InvalidSequencesSection)?;
    let offset_code = offset_entry.symbol as u8;
    if offset_code >= 32 {
        return Err(Error::InvalidSequencesSection);
    }
    let offset_value = (1u32 << offset_code) + bits.read(offset_code)?;
    let match_length = match_base + bits.read(match_bits)?;
    let literal_length = literal_base + bits.read(literal_bits)?;
    let offset = resolve_offset(offset_value, literal_length, offsets)?;
    Ok(Sequence {
        literals: literal_length,
        length: match_length,
        offset,
    })
}

fn resolve_offset(value: u32, literals: u32, previous: &mut [u32; 3]) -> Result<u32> {
    let offset;
    if value > 3 {
        offset = value - 3;
        previous[2] = previous[1];
        previous[1] = previous[0];
        previous[0] = offset;
    } else if literals == 0 {
        offset = match value {
            1 => previous[1],
            2 => previous[2],
            3 => previous[0].checked_sub(1).ok_or(Error::InvalidOffset)?,
            _ => return Err(Error::InvalidOffset),
        };
        match value {
            1 => previous.swap(0, 1),
            2 => {
                let old = previous[2];
                previous[2] = previous[1];
                previous[1] = previous[0];
                previous[0] = old;
            }
            3 => {
                previous[2] = previous[1];
                previous[1] = previous[0];
                previous[0] = offset;
            }
            _ => {}
        }
    } else {
        offset = previous[(value - 1) as usize];
        if value == 2 {
            previous.swap(0, 1);
        } else if value == 3 {
            let old = previous[2];
            previous[2] = previous[1];
            previous[1] = previous[0];
            previous[0] = old;
        }
    }
    if offset == 0 {
        return Err(Error::InvalidOffset);
    }
    Ok(offset)
}

pub(crate) const LITERAL_LENGTHS: [(u32, u8); 36] = [
    (0, 0),
    (1, 0),
    (2, 0),
    (3, 0),
    (4, 0),
    (5, 0),
    (6, 0),
    (7, 0),
    (8, 0),
    (9, 0),
    (10, 0),
    (11, 0),
    (12, 0),
    (13, 0),
    (14, 0),
    (15, 0),
    (16, 1),
    (18, 1),
    (20, 1),
    (22, 1),
    (24, 2),
    (28, 2),
    (32, 3),
    (40, 3),
    (48, 4),
    (64, 6),
    (128, 7),
    (256, 8),
    (512, 9),
    (1024, 10),
    (2048, 11),
    (4096, 12),
    (8192, 13),
    (16384, 14),
    (32768, 15),
    (65536, 16),
];
pub(crate) const MATCH_LENGTHS: [(u32, u8); 53] = [
    (3, 0),
    (4, 0),
    (5, 0),
    (6, 0),
    (7, 0),
    (8, 0),
    (9, 0),
    (10, 0),
    (11, 0),
    (12, 0),
    (13, 0),
    (14, 0),
    (15, 0),
    (16, 0),
    (17, 0),
    (18, 0),
    (19, 0),
    (20, 0),
    (21, 0),
    (22, 0),
    (23, 0),
    (24, 0),
    (25, 0),
    (26, 0),
    (27, 0),
    (28, 0),
    (29, 0),
    (30, 0),
    (31, 0),
    (32, 0),
    (33, 0),
    (34, 0),
    (35, 1),
    (37, 1),
    (39, 1),
    (41, 1),
    (43, 2),
    (47, 2),
    (51, 3),
    (59, 3),
    (67, 4),
    (83, 4),
    (99, 5),
    (131, 7),
    (259, 8),
    (515, 9),
    (1027, 10),
    (2051, 11),
    (4099, 12),
    (8195, 13),
    (16387, 14),
    (32771, 15),
    (65539, 16),
];
