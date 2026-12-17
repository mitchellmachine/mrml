use super::{MAX_SYSTEM_RELEASE_BYTES, ReadError};

pub(crate) const MAX_RESPONSE_HEAD_BYTES: usize = 8192;

/// Parse an isolated header block without the terminating CRLF pair.
pub fn body_length(head: &[u8]) -> Result<usize, ReadError> {
    if head.len() > MAX_RESPONSE_HEAD_BYTES - 4 {
        return Err(ReadError::TooLarge);
    }
    let head = core::str::from_utf8(head).map_err(|_| ReadError::InvalidFrame)?;
    let mut lines = head.split("\r\n");
    let status = lines
        .next()
        .and_then(|s| s.strip_prefix("HTTP/1.1 200 "))
        .ok_or(ReadError::InvalidFrame)?;
    if !status.bytes().all(|b| (32..127).contains(&b)) {
        return Err(ReadError::InvalidFrame);
    }
    let mut length = None;
    for line in lines {
        let (name, value) = line.split_once(':').ok_or(ReadError::InvalidFrame)?;
        if name.is_empty()
            || !name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
            || !value.bytes().all(|b| (32..127).contains(&b) || b == b'\t')
        {
            return Err(ReadError::InvalidFrame);
        }
        if name.eq_ignore_ascii_case("Content-Length") {
            let value = value.trim_matches([' ', '\t']);
            if length.is_some() || value.is_empty() || !value.bytes().all(|b| b.is_ascii_digit()) {
                return Err(ReadError::InvalidFrame);
            }
            length = Some(value.parse().map_err(|_| ReadError::TooLarge)?);
        } else if [
            "Transfer-Encoding",
            "Content-Encoding",
            "Location",
            "Content-Range",
        ]
        .iter()
        .any(|h| name.eq_ignore_ascii_case(h))
        {
            return Err(ReadError::InvalidFrame);
        }
    }
    match length {
        None | Some(0) => Err(ReadError::InvalidFrame),
        Some(n) if n > MAX_SYSTEM_RELEASE_BYTES => Err(ReadError::TooLarge),
        Some(n) => Ok(n),
    }
}

/// Locate the declared body range once the complete header is present.
/// A caller extending a previously checked prefix only needs to recheck the
/// last three bytes of that prefix for a split header terminator.
pub(crate) fn response_extent(
    response: &[u8],
    previously_checked: usize,
) -> Result<Option<core::ops::Range<usize>>, ReadError> {
    let prefix = &response[..response.len().min(MAX_RESPONSE_HEAD_BYTES)];
    let start = previously_checked.min(prefix.len()).saturating_sub(3);
    let Some(offset) = prefix[start..]
        .windows(4)
        .position(|bytes| bytes == b"\r\n\r\n")
    else {
        return if prefix.len() == MAX_RESPONSE_HEAD_BYTES {
            Err(ReadError::TooLarge)
        } else {
            Ok(None)
        };
    };
    let head_end = start + offset;
    let length = body_length(&prefix[..head_end])?;
    let body_start = head_end + 4;
    Ok(Some(body_start..body_start + length))
}

/// Borrow the body from one complete, bounded response supplied by the
/// transport owner. This framing check grants no release or route authority.
pub fn response_body(response: &[u8]) -> Result<&[u8], ReadError> {
    let body = response_extent(response, 0)?.ok_or(ReadError::InvalidFrame)?;
    if response.len() != body.end {
        return Err(ReadError::InvalidFrame);
    }
    Ok(&response[body])
}

#[cfg(test)]
#[test]
fn complete_response_has_exact_validated_body() {
    let head = b"HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\n";
    let mut frame = [0; 64];
    frame[..head.len()].copy_from_slice(head);
    frame[head.len()..head.len() + 3].copy_from_slice(b"abc");
    assert_eq!(response_body(&frame[..head.len() + 3]), Ok(b"abc".as_slice()));
    assert_eq!(response_body(&frame[..head.len() + 2]), Err(ReadError::InvalidFrame));
    assert_eq!(response_body(&frame[..head.len() + 4]), Err(ReadError::InvalidFrame));
    assert_eq!(response_body(&[b'a'; 8192]), Err(ReadError::TooLarge));
    assert_eq!(
        response_body(b"HTTP/1.1 503 Retry\r\nContent-Length: 3\r\n\r\nabc"),
        Err(ReadError::InvalidFrame),
    );
}

#[cfg(test)]
#[test]
fn only_unambiguous_success_length_is_accepted() {
    assert_eq!(body_length(b"HTTP/1.1 200 OK\r\nContent-Length: 8"), Ok(8));
    for header in [
        b"HTTP/1.1 302 Found\r\nContent-Length: 8".as_slice(),
        b"HTTP/1.1 200 OK\r\nContent-Length: 8\r\nContent-Length: 8",
        b"HTTP/1.1 200 OK\r\nContent-Length: 8\r\nTransfer-Encoding: chunked",
        b"HTTP/1.1 200 OK\r\nContent-Length: -1",
    ] {
        assert_eq!(body_length(header), Err(ReadError::InvalidFrame));
    }
}

#[cfg(test)]
#[test]
fn exact_header_limit_preserves_split_terminator_and_body() {
    const BODY: &[u8; 5] = b"alpha";
    let head = b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nX-Fixture: ";
    let head_end = MAX_RESPONSE_HEAD_BYTES - 4;
    let mut frame = [b'x'; MAX_RESPONSE_HEAD_BYTES + BODY.len()];
    frame[..head.len()].copy_from_slice(head);
    frame[head_end..MAX_RESPONSE_HEAD_BYTES].copy_from_slice(b"\r\n\r\n");
    frame[MAX_RESPONSE_HEAD_BYTES..].copy_from_slice(BODY);

    assert_eq!(body_length(&frame[..head_end]), Ok(BODY.len()));
    let declared_body = MAX_RESPONSE_HEAD_BYTES..frame.len();
    for split in head_end..MAX_RESPONSE_HEAD_BYTES {
        assert_eq!(response_extent(&frame[..split], 0), Ok(None));
        assert_eq!(
            response_extent(&frame[..MAX_RESPONSE_HEAD_BYTES], split),
            Ok(Some(declared_body.clone()))
        );
    }
    let body = response_body(&frame).unwrap();
    assert_eq!(body, BODY);
    assert_eq!(body.as_ptr(), frame[MAX_RESPONSE_HEAD_BYTES..].as_ptr());
}

#[cfg(test)]
#[test]
fn response_header_one_byte_over_limit_is_rejected() {
    const BODY: &[u8; 5] = b"alpha";
    const HEADER_BYTES: usize = MAX_RESPONSE_HEAD_BYTES + 1;
    let head = b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nX-Fixture: ";
    let head_end = HEADER_BYTES - 4;
    let mut frame = [b'x'; HEADER_BYTES + BODY.len()];
    frame[..head.len()].copy_from_slice(head);
    frame[head_end..HEADER_BYTES].copy_from_slice(b"\r\n\r\n");
    frame[HEADER_BYTES..].copy_from_slice(BODY);

    assert_eq!(body_length(&frame[..head_end]), Err(ReadError::TooLarge));
    assert_eq!(response_body(&frame), Err(ReadError::TooLarge));
    for split in head_end..MAX_RESPONSE_HEAD_BYTES {
        assert_eq!(response_extent(&frame[..split], 0), Ok(None));
        assert_eq!(
            response_extent(&frame[..MAX_RESPONSE_HEAD_BYTES], split),
            Err(ReadError::TooLarge)
        );
    }
}
