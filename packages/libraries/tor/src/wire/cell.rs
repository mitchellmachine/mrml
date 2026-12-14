//! Exact, read-only inspection of one wide cell after link negotiation.
//! <https://spec.torproject.org/tor-spec/cell-packet-format.html>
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

fn body_layout(command: u8, rest: &[u8]) -> Option<(Framing, &[u8], usize)> {
    if command == VERSIONS_COMMAND || command >= FIRST_VARIABLE_COMMAND {
        let [hi, lo, body @ ..] = rest else {
            return None;
        };
        let len = usize::from(u16::from_be_bytes([*hi, *lo]));
        Some((Framing::Variable, body, len))
    } else {
        Some((Framing::Fixed, rest, CELL_BODY_LEN))
    }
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
            body_layout(command, rest).ok_or(Error::IncompleteHeader)?;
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

    /// Inspect the first negotiated-width cell in a caller-supplied buffer.
    /// Returns the borrowed cell and the original suffix, or `Ok(None)`
    /// while the first header or body is incomplete. The caller retains the
    /// input and decides when to advance. Initial VERSIONS uses its own reader.
    pub fn inspect_cell_prefix<'a>(
        &self,
        input: &'a [u8],
    ) -> Result<Option<(CellFrame<'a>, &'a [u8])>, Error> {
        let [_, _, _, _, command, rest @ ..] = input else {
            return Ok(None);
        };
        let Some((_, body, expected_len)) = body_layout(*command, rest) else {
            return Ok(None);
        };
        let header_len = input.len() - body.len();
        let Some((frame, remainder)) = input.split_at_checked(header_len + expected_len) else {
            return Ok(None);
        };
        self.inspect_cell(frame).map(|cell| Some((cell, remainder)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn link(version: u8) -> Negotiated {
        Negotiated::from_initial(&[0, 0, 7, 0, 2, 0, version]).unwrap()
    }

    const EMPTY_VARIABLE: [u8; 7] = [0, 0, 0, 0, 128, 0, 0];
    const LATER_VERSIONS: [u8; 9] = [0, 0, 0, 0, 7, 0, 2, 0, 5];

    fn fixed_frame() -> [u8; 514] {
        let mut frame = [0; 514];
        frame[..5].copy_from_slice(&[0x80, 0, 0, 42, 3]);
        frame[5] = 0x34;
        frame[513] = 0x12;
        frame
    }

    fn variable_frame() -> [u8; 263] {
        let mut frame = [0; 263];
        frame[..7].copy_from_slice(&[0, 0, 0, 0, 128, 1, 0]);
        frame
    }

    #[test]
    fn reads_fixed_body_and_big_endian_circuit_id() {
        let frame = fixed_frame();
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
        let frame = variable_frame();
        let link = link(5);
        let parsed = link.inspect_cell(&frame).unwrap();
        assert_eq!(parsed.circuit_id, 0);
        assert_eq!(parsed.command, 128);
        assert_eq!(parsed.framing, Framing::Variable);
        assert_eq!(parsed.body.len(), 256);
        assert!(core::ptr::eq(parsed.body.as_ptr(), frame[7..].as_ptr()));
        let empty = link.inspect_cell(&EMPTY_VARIABLE).unwrap();
        assert_eq!(empty.framing, Framing::Variable);
        assert!(empty.body.is_empty());
    }

    #[test]
    fn later_versions_uses_the_wide_variable_format() {
        let parsed = link(4).inspect_cell(&LATER_VERSIONS).unwrap();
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

    #[test]
    fn prefix_returns_one_borrowed_cell_and_the_original_remainder() {
        let variable = variable_frame();
        let fixed = fixed_frame();
        let frames = [variable.as_slice(), fixed.as_slice(), &LATER_VERSIONS];
        let mut input = [0; 263 + 514 + 9];
        let mut remaining = input.as_mut_slice();
        for frame in frames {
            let (destination, suffix) = remaining.split_at_mut(frame.len());
            destination.copy_from_slice(frame);
            remaining = suffix;
        }

        for version in [4, 5] {
            let negotiated = link(version);
            let mut remaining = input.as_slice();
            for frame in frames {
                let exact = negotiated.inspect_cell(frame).unwrap();
                let (parsed, suffix) = negotiated.inspect_cell_prefix(remaining).unwrap().unwrap();
                assert_eq!(parsed.circuit_id, exact.circuit_id);
                assert_eq!(parsed.command, exact.command);
                assert_eq!(parsed.framing, exact.framing);
                assert_eq!(parsed.body, exact.body);
                let header_len = frame.len() - exact.body.len();
                assert!(core::ptr::eq(
                    parsed.body.as_ptr(),
                    remaining[header_len..].as_ptr(),
                ));
                assert_eq!(suffix, &remaining[frame.len()..]);
                assert!(core::ptr::eq(
                    suffix.as_ptr(),
                    remaining[frame.len()..].as_ptr(),
                ));
                remaining = suffix;
            }
            assert!(remaining.is_empty());
        }
    }

    #[test]
    fn prefix_waits_for_a_split_header_or_body() {
        let fixed = fixed_frame();
        let variable = variable_frame();
        let frames = [
            fixed.as_slice(),
            variable.as_slice(),
            &LATER_VERSIONS,
            &EMPTY_VARIABLE,
        ];
        for version in [4, 5] {
            let negotiated = link(version);
            for frame in frames {
                for end in 0..frame.len() {
                    assert!(
                        negotiated
                            .inspect_cell_prefix(&frame[..end])
                            .unwrap()
                            .is_none()
                    );
                }
                let (parsed, suffix) = negotiated.inspect_cell_prefix(frame).unwrap().unwrap();
                assert_eq!(parsed.body, negotiated.inspect_cell(frame).unwrap().body);
                assert!(suffix.is_empty());
            }
        }
    }
}
