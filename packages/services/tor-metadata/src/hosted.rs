use super::{MAX_SYSTEM_RELEASE_BYTES, ReadError};

/// Parse an isolated header block without the terminating CRLF pair.
pub fn body_length(head: &[u8]) -> Result<usize, ReadError> {
    if head.len() > 8192 - 4 {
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

/// Borrow the body from one complete, bounded response supplied by the
/// transport owner. This framing check grants no release or route authority.
pub fn response_body(response: &[u8]) -> Result<&[u8], ReadError> {
    const MAX_HEAD: usize = 8192;
    let prefix = &response[..response.len().min(MAX_HEAD)];
    let head_end = prefix.windows(4).position(|bytes| bytes == b"\r\n\r\n")
        .ok_or(if prefix.len() == MAX_HEAD { ReadError::TooLarge } else { ReadError::InvalidFrame })?;
    let length = body_length(&prefix[..head_end])?;
    let body = &response[head_end + 4..];
    if body.len() != length {
        return Err(ReadError::InvalidFrame);
    }
    Ok(body)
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
