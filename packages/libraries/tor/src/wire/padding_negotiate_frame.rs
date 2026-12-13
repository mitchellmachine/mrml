//! Offline exact-frame inspection for link-v5 PADDING_NEGOTIATE.
#![forbid(unsafe_code)]

use super::CELL_BODY_LEN;
use super::padding_negotiate::{self, UnverifiedPaddingRequest};
use super::versions::Negotiated;

const PADDING_NEGOTIATE: u8 = 12;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    UnsupportedLinkVersion,
    Frame,
    Body(padding_negotiate::Error),
}

/// Inspect one exact fixed cell. C Tor sends and Arti expects a zero CircID
/// for PADDING_NEGOTIATE. This follows those implementations despite the
/// Tor command table marking it C=Y (a nonzero CircID).
///
/// The decoded request is unverified. Channel policy belongs to the caller.
pub fn inspect(link: &Negotiated, cell: &[u8]) -> Result<UnverifiedPaddingRequest, Error> {
    if link.version() != 5 {
        return Err(Error::UnsupportedLinkVersion);
    }
    let [0, 0, 0, 0, PADDING_NEGOTIATE, body @ ..] = cell else {
        return Err(Error::Frame);
    };
    if body.len() != CELL_BODY_LEN {
        return Err(Error::Frame);
    }
    padding_negotiate::inspect_body(body).map_err(Error::Body)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn link(version: u8) -> Negotiated {
        Negotiated::from_initial(&[0, 0, 7, 0, 2, 0, version]).unwrap()
    }

    fn fixture(fields: [u8; 6]) -> [u8; 514] {
        let mut cell = [0; 514];
        cell[4] = 12;
        cell[5..11].copy_from_slice(&fields);
        cell
    }

    #[test]
    fn inspects_start_and_stop_with_zero_circuit_id() {
        let link = link(5);
        let mut cell = fixture([0, 2, 0x05, 0xdc, 0x25, 0x1c]);
        cell[513] = 0x7a;
        assert_eq!(
            inspect(&link, &cell),
            Ok(UnverifiedPaddingRequest::Start {
                low_ms: 1500,
                high_ms: 9500,
            })
        );
        cell[6] = 1;
        assert_eq!(inspect(&link, &cell), Ok(UnverifiedPaddingRequest::Stop));
    }

    #[test]
    fn refuses_nonzero_circuit_id_and_wrong_command() {
        let link = link(5);
        for id_octet in 0..4 {
            let mut cell = fixture([0, 1, 0, 0, 0, 0]);
            cell[id_octet] = 1;
            assert_eq!(inspect(&link, &cell), Err(Error::Frame));
        }
        let mut cell = fixture([0, 1, 0, 0, 0, 0]);
        cell[4] = 8;
        assert_eq!(inspect(&link, &cell), Err(Error::Frame));
    }

    #[test]
    fn requires_link_v5_and_exact_frame_length() {
        let cell = fixture([0, 1, 0, 0, 0, 0]);
        assert_eq!(inspect(&link(4), &cell), Err(Error::UnsupportedLinkVersion));
        let link = link(5);
        assert_eq!(inspect(&link, &cell[..4]), Err(Error::Frame));
        assert_eq!(inspect(&link, &cell[..513]), Err(Error::Frame));
        let mut extended = [0; 515];
        extended[..514].copy_from_slice(&cell);
        assert_eq!(inspect(&link, &extended), Err(Error::Frame));
    }

    #[test]
    fn returns_body_errors_after_frame_validation() {
        let cell = fixture([1, 1, 0, 0, 0, 0]);
        assert_eq!(
            inspect(&link(5), &cell),
            Err(Error::Body(padding_negotiate::Error::UnsupportedVersion))
        );
    }
}
