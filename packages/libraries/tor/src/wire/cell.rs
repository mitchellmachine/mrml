//! Exact, read-only inspection of one wide cell after link negotiation.
//! https://spec.torproject.org/tor-spec/cell-packet-format.html
#![forbid(unsafe_code)]

use super::CELL_BODY_LEN;
use super::versions::Negotiated;

const VERSIONS_COMMAND: u8 = 7;
const FIRST_VARIABLE_COMMAND: u8 = 128;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Framing {
    Fixed,
    Variable,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    IncompleteHeader,
    WrongBodyLength,
}

/// The raw header values and exact body of a caller-supplied cell.
pub struct CellFrame<'a> {
    pub circuit_id: u32,
    pub command: u8,
    pub framing: Framing,
    pub body: &'a [u8],
}

impl Negotiated {
    /// Inspect exactly one cell using the wide format shared by links 4 and 5.
    /// The initial VERSIONS cell uses the separate negotiation reader.
    /// Command-specific validity remains the caller's responsibility.
    pub fn inspect_cell<'a>(&self, frame: &'a [u8]) -> Result<CellFrame<'a>, Error> {
        let [a, b, c, d, command, rest @ ..] = frame else {
            return Err(Error::IncompleteHeader);
        };
        let command = *command;
        let circuit_id = u32::from_be_bytes([*a, *b, *c, *d]);
        let (framing, body, expected_len) =
            if command == VERSIONS_COMMAND || command >= FIRST_VARIABLE_COMMAND {
                let [hi, lo, body @ ..] = rest else {
                    return Err(Error::IncompleteHeader);
                };
                let len = usize::from(u16::from_be_bytes([*hi, *lo]));
                (Framing::Variable, body, len)
            } else {
                (Framing::Fixed, rest, CELL_BODY_LEN)
            };
        if body.len() != expected_len {
            return Err(Error::WrongBodyLength);
        }

        Ok(CellFrame {
            circuit_id,
            command,
            framing,
            body,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn link(version: u8) -> Negotiated {
        Negotiated::from_initial(&[0, 0, 7, 0, 2, 0, version]).unwrap()
    }

    #[test]
    fn reads_fixed_body_and_big_endian_circuit_id() {
        let mut frame = [0; 514];
        frame[..5].copy_from_slice(&[0x80, 0, 0, 42, 3]);
        frame[5] = 0x34;
        frame[513] = 0x12;
        for version in [4, 5] {
            let parsed = link(version).inspect_cell(&frame).unwrap();
            assert_eq!(parsed.circuit_id, 0x8000_002a);
            assert_eq!(parsed.command, 3);
            assert_eq!(parsed.framing, Framing::Fixed);
            assert_eq!(parsed.body, &frame[5..]);
            assert!(core::ptr::eq(parsed.body.as_ptr(), frame[5..].as_ptr()));
        }
    }

    #[test]
    fn reads_big_endian_variable_length_and_empty_body() {
        let mut frame = [0; 263];
        frame[..7].copy_from_slice(&[0, 0, 0, 0, 128, 1, 0]);
        let link = link(5);
        let parsed = link.inspect_cell(&frame).unwrap();
        assert_eq!(parsed.circuit_id, 0);
        assert_eq!(parsed.command, 128);
        assert_eq!(parsed.framing, Framing::Variable);
        assert_eq!(parsed.body.len(), 256);
        assert!(core::ptr::eq(parsed.body.as_ptr(), frame[7..].as_ptr()));
        let empty = link.inspect_cell(&[0, 0, 0, 0, 128, 0, 0]).unwrap();
        assert_eq!(empty.framing, Framing::Variable);
        assert!(empty.body.is_empty());
    }

    #[test]
    fn later_versions_uses_the_wide_variable_format() {
        let parsed = link(4)
            .inspect_cell(&[0, 0, 0, 0, 7, 0, 2, 0, 5])
            .unwrap();
        assert_eq!(parsed.framing, Framing::Variable);
        assert_eq!(parsed.command, 7);
        assert_eq!(parsed.body, &[0, 5]);
    }

    #[test]
    fn rejects_short_headers_and_inexact_bodies() {
        let link = link(5);
        for frame in [&[0, 0, 0, 0][..], &[0, 0, 0, 0, 128, 0]] {
            assert!(matches!(
                link.inspect_cell(frame),
                Err(Error::IncompleteHeader)
            ));
        }
        let fixed = [0; 515];
        for end in [513, 515] {
            assert!(matches!(
                link.inspect_cell(&fixed[..end]),
                Err(Error::WrongBodyLength)
            ));
        }
        let variable = [0, 0, 0, 0, 128, 0, 2, 0, 0, 0];
        for end in [8, 10] {
            assert!(matches!(
                link.inspect_cell(&variable[..end]),
                Err(Error::WrongBodyLength)
            ));
        }
    }
}
