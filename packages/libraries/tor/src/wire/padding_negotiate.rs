//! Read-only PADDING_NEGOTIATE body framing for Tor link version 5.
//! <https://spec.torproject.org/tor-spec/channels.html#link-padding>
#![forbid(unsafe_code)]

use super::CELL_BODY_LEN;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    BodyLength,
    UnsupportedVersion,
    UnsupportedCommand,
}

/// The version-0 request as reported by the sender.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum UnverifiedPaddingRequest {
    Stop,
    /// Raw unsigned milliseconds, including any values requiring policy
    /// handling by the channel owner.
    Start { low_ms: u16, high_ms: u16 },
}

/// Inspect an already identified PADDING_NEGOTIATE cell body. Outer framing
/// and padding policy belong to the channel owner. Ignore the fixed-cell
/// padding tail and the timeout fields of a stop request.
pub fn inspect_body(body: &[u8]) -> Result<UnverifiedPaddingRequest, Error> {
    let body: &[u8; CELL_BODY_LEN] = body.try_into().map_err(|_| Error::BodyLength)?;
    let &[version, command, low_hi, low_lo, high_hi, high_lo, ..] = body;
    if version != 0 {
        return Err(Error::UnsupportedVersion);
    }
    match command {
        1 => Ok(UnverifiedPaddingRequest::Stop),
        2 => Ok(UnverifiedPaddingRequest::Start {
            low_ms: u16::from_be_bytes([low_hi, low_lo]),
            high_ms: u16::from_be_bytes([high_hi, high_lo]),
        }),
        _ => Err(Error::UnsupportedCommand),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fixture(fields: [u8; 6]) -> [u8; 509] {
        let mut body = [0; 509];
        body[..6].copy_from_slice(&fields);
        body
    }

    #[test]
    fn start_reads_big_endian_timeouts_and_ignores_padding() {
        let mut body = fixture([0, 2, 0x05, 0xdc, 0x25, 0x1c]);
        body[6] = 0x7a;
        body[508] = 0x11;
        assert_eq!(
            inspect_body(&body),
            Ok(UnverifiedPaddingRequest::Start {
                low_ms: 1500,
                high_ms: 9500,
            })
        );
    }

    #[test]
    fn start_preserves_default_request_and_unordered_bounds() {
        assert_eq!(
            inspect_body(&fixture([0, 2, 0, 0, 0, 0])),
            Ok(UnverifiedPaddingRequest::Start {
                low_ms: 0,
                high_ms: 0,
            })
        );
        assert_eq!(
            inspect_body(&fixture([0, 2, 0x25, 0x1c, 0x05, 0xdc])),
            Ok(UnverifiedPaddingRequest::Start {
                low_ms: 9500,
                high_ms: 1500,
            })
        );
    }

    #[test]
    fn stop_ignores_both_timeouts() {
        assert_eq!(
            inspect_body(&fixture([0, 1, 0x05, 0xdc, 0x25, 0x1c])),
            Ok(UnverifiedPaddingRequest::Stop)
        );
    }

    #[test]
    fn rejects_unsupported_versions_and_commands() {
        assert_eq!(
            inspect_body(&fixture([1, 2, 0, 0, 0, 0])),
            Err(Error::UnsupportedVersion)
        );
        assert_eq!(
            inspect_body(&fixture([0, 3, 0, 0, 0, 0])),
            Err(Error::UnsupportedCommand)
        );
    }

    #[test]
    fn requires_exactly_one_fixed_cell_body() {
        let body = fixture([0, 1, 0, 0, 0, 0]);
        for end in [0, 6, 508] {
            assert_eq!(inspect_body(&body[..end]), Err(Error::BodyLength));
        }
        let mut long = [0; 510];
        long[..509].copy_from_slice(&body);
        assert_eq!(inspect_body(&long), Err(Error::BodyLength));
    }
}
