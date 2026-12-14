//! Read-only AUTH_CHALLENGE framing for link versions 4 and 5.
//! <https://spec.torproject.org/tor-spec/negotiating-channels.html#auth_challenge-cells>
#![forbid(unsafe_code)]

use super::channel_variable_body;

const AUTH_CHALLENGE: u8 = 130;
const CHALLENGE_LEN: usize = 32;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    Frame,
    Record,
}

/// A responder's unverified challenge and advertised method IDs.
pub struct UnverifiedAuthChallenge<'a> {
    pub challenge: &'a [u8; CHALLENGE_LEN],
    methods: &'a [u8],
}

impl UnverifiedAuthChallenge<'_> {
    /// Yield the advertised method IDs in wire order, including obsolete or
    /// unknown values. This reader performs no method selection or support check.
    pub fn methods(&self) -> impl ExactSizeIterator<Item = u16> + '_ {
        self.methods
            .chunks_exact(2)
            .map(|pair| u16::from_be_bytes([pair[0], pair[1]]))
    }
}

/// Inspect exactly one negotiated-width cell. Ignore bytes after its declared
/// method list within the cell. Return only borrowed, unverified input.
pub fn inspect(cell: &[u8]) -> Result<UnverifiedAuthChallenge<'_>, Error> {
    let body = channel_variable_body(cell, AUTH_CHALLENGE).ok_or(Error::Frame)?;
    let (challenge, rest) = body
        .split_first_chunk::<CHALLENGE_LEN>()
        .ok_or(Error::Record)?;
    let [hi, lo, entries @ ..] = rest else {
        return Err(Error::Record);
    };
    let count = usize::from(u16::from_be_bytes([*hi, *lo]));
    let method_bytes = count.checked_mul(2).ok_or(Error::Record)?;
    let methods = entries.get(..method_bytes).ok_or(Error::Record)?;
    Ok(UnverifiedAuthChallenge { challenge, methods })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{vec, vec::Vec};

    const CHALLENGE: [u8; CHALLENGE_LEN] = [0x5a; CHALLENGE_LEN];

    fn frame(body: &[u8]) -> Vec<u8> {
        let mut cell = vec![0, 0, 0, 0, 130];
        cell.extend(u16::try_from(body.len()).unwrap().to_be_bytes());
        cell.extend_from_slice(body);
        cell
    }

    #[test]
    fn borrows_the_challenge_and_preserves_advertised_method_ids() {
        let mut body = CHALLENGE.to_vec();
        body.extend_from_slice(&[0, 4, 0, 3, 0, 1, 0x12, 0x34, 0, 2]);
        let cell = frame(&body);
        let view = inspect(&cell).unwrap();
        assert!(view.challenge == &CHALLENGE);
        assert!(core::ptr::eq(view.challenge.as_ptr(), cell[7..].as_ptr()));
        assert_eq!(view.methods().len(), 4);
        assert!(view.methods().eq([3, 1, 0x1234, 2]));
    }

    #[test]
    fn in_cell_tail_is_outside_the_declared_list() {
        let mut body = CHALLENGE.to_vec();
        body.extend_from_slice(&[0, 1, 0, 3, 0, 1, 0xee]);
        assert!(inspect(&frame(&body)).unwrap().methods().eq([3]));
        body[33] = 0;
        assert_eq!(inspect(&frame(&body)).unwrap().methods().next(), None);
    }

    #[test]
    fn method_count_uses_both_bytes() {
        let mut body = CHALLENGE.to_vec();
        body.extend_from_slice(&[1, 0]);
        for _ in 0..256 {
            body.extend_from_slice(&[0, 3]);
        }
        let cell = frame(&body);
        assert_eq!(inspect(&cell).unwrap().methods().len(), 256);
    }

    #[test]
    fn incomplete_challenge_count_or_entire_method_list_is_rejected() {
        for length in [0, 31, 32, 33] {
            let body = [0; 33];
            assert!(matches!(
                inspect(&frame(&body[..length])),
                Err(Error::Record)
            ));
        }
        let mut body = CHALLENGE.to_vec();
        body.extend_from_slice(&[0, 2, 0, 3, 0]);
        assert!(matches!(inspect(&frame(&body)), Err(Error::Record)));
    }

    #[test]
    fn requires_the_exact_wide_channel_frame() {
        let mut body = CHALLENGE.to_vec();
        body.extend_from_slice(&[0, 0]);
        let mut cell = frame(&body);
        assert!(matches!(inspect(&cell[..6]), Err(Error::Frame)));
        assert!(matches!(
            inspect(&cell[..cell.len() - 1]),
            Err(Error::Frame)
        ));
        assert!(matches!(inspect(&cell[2..]), Err(Error::Frame)));
        cell[3] = 1;
        assert!(matches!(inspect(&cell), Err(Error::Frame)));
        cell[3] = 0;
        cell[4] = 129;
        assert!(matches!(inspect(&cell), Err(Error::Frame)));
        cell[4] = 130;
        cell.push(0);
        assert!(matches!(inspect(&cell), Err(Error::Frame)));
    }
}
