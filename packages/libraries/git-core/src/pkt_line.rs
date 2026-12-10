//! Git packet-line headers, independent of stream ownership or repository policy.

/// Maximum packet-line length, including the four-byte hexadecimal header.
pub const MAX_PKT_LINE_BYTES: usize = 65_520;

/// Preserve each caller's accepted wire syntax.
#[derive(Clone, Copy)]
pub enum PktLineHex {
    Lowercase,
    EitherCase,
}

/// Decode only the four hexadecimal digits. A framing caller must interpret
/// control records and enforce its own payload and resource limits.
pub fn decode_pkt_line_header(header: [u8; 4], letters: PktLineHex) -> Option<u16> {
    let mut value = 0;
    for byte in header {
        let digit = match byte {
            b'0'..=b'9' => byte - b'0',
            b'a'..=b'f' => byte - b'a' + 10,
            b'A'..=b'F' if matches!(letters, PktLineHex::EitherCase) => byte - b'A' + 10,
            _ => return None,
        };
        value = (value << 4) | u16::from(digit);
    }
    Some(value)
}

pub fn encode_pkt_line_header(value: u16) -> [u8; 4] {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    [
        HEX[((value >> 12) & 15) as usize],
        HEX[((value >> 8) & 15) as usize],
        HEX[((value >> 4) & 15) as usize],
        HEX[(value & 15) as usize],
    ]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lowercase_headers_round_trip() {
        for length in 0..=u16::MAX {
            let header = encode_pkt_line_header(length);
            assert_eq!(decode_pkt_line_header(header, PktLineHex::Lowercase), Some(length));
        }
    }

    #[test]
    fn letter_case_policy_and_malformed_digits_are_distinct() {
        assert_eq!(decode_pkt_line_header(*b"00aB", PktLineHex::EitherCase), Some(171));
        assert_eq!(decode_pkt_line_header(*b"00aB", PktLineHex::Lowercase), None);
        assert_eq!(decode_pkt_line_header(*b"00ag", PktLineHex::EitherCase), None);
    }
}
