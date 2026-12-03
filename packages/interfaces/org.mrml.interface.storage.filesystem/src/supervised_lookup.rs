//! Version 1 of the supervised, copied-name Lookup. The nested call uses
//! filesystem v3. The kernel envelope covers both the selector and its bytes.
use super::*;

const TAG: &[u8; 8] = b"MRFSLK01";
const NAME_START: usize = TAG.len() + LOOKUP_REQUEST_BYTES;
pub const REQUEST_BYTES: usize = NAME_START + 12;
pub const RESPONSE_BYTES: usize = TAG.len() + LOOKUP_RESPONSE_BYTES;

pub fn is_v1(wire: &[u8]) -> bool {
    wire.starts_with(TAG)
}

fn short_key(name: &[u8]) -> Result<[u8; 11], ProtocolError> {
    let mut parts = name.split(|b| *b == b'.');
    let stem = parts.next().unwrap_or_default();
    let extension = parts.next();
    if stem.is_empty()
        || stem.len() > 8
        || extension.is_some_and(|ext| ext.is_empty() || ext.len() > 3)
        || parts.next().is_some()
    {
        return Err(ProtocolError::InvalidRequest);
    }
    let extension = extension.unwrap_or_default();
    if !stem
        .iter()
        .chain(extension)
        .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || matches!(*b, b'_' | b'-'))
    {
        return Err(ProtocolError::InvalidRequest);
    }
    let mut key = [b' '; 11];
    key[..stem.len()].copy_from_slice(stem);
    key[8..8 + extension.len()].copy_from_slice(extension);
    Ok(key)
}

pub fn encode_request(
    volume: OpaqueHandle,
    generation: u64,
    root: OpaqueHandle,
    name: &[u8],
) -> Result<[u8; REQUEST_BYTES], ProtocolError> {
    short_key(name)?;
    let view = BorrowedReadView::within(0, name.len() as u64, name.len() as u64)
        .ok_or(ProtocolError::InvalidRequest)?;
    let mut wire = [0; REQUEST_BYTES];
    wire[..TAG.len()].copy_from_slice(TAG);
    wire[TAG.len()..NAME_START]
        .copy_from_slice(&encode_lookup_request(volume, generation, root, view)?);
    wire[NAME_START..NAME_START + name.len()].copy_from_slice(name);
    Ok(wire)
}

pub struct CopiedLookup<'a> {
    pub request: &'a [u8; LOOKUP_REQUEST_BYTES],
    pub selector: LookupRequest,
    pub name: &'a mut [u8],
    pub short_name: [u8; 11],
}

pub fn decode_request(wire: &mut [u8]) -> Result<CopiedLookup<'_>, ProtocolError> {
    if !is_v1(wire) || wire.len() != REQUEST_BYTES {
        return Err(ProtocolError::InvalidHeader);
    }
    let (header, padded) = wire.split_at_mut(NAME_START);
    let request = (&header[TAG.len()..])
        .try_into()
        .map_err(|_| ProtocolError::InvalidHeader)?;
    let selector = decode_lookup_request(request, padded.len() as u64)?;
    let (name, padding) = padded.split_at_mut(selector.name.length() as usize);
    if selector.name.offset() != 0 || padding.iter().any(|b| *b != 0) {
        return Err(ProtocolError::InvalidRequest);
    }
    Ok(CopiedLookup {
        request,
        selector,
        short_name: short_key(name)?,
        name,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn copied_name_is_canonical_and_bound_to_the_exact_v3_view() {
        let volume = OpaqueHandle::new(2, 4).unwrap();
        let root = OpaqueHandle::new(3, 6).unwrap();
        for name in [
            b"file.txt".as_slice(),
            b"F.",
            b"F..T",
            b"A/B",
            b"123456789.T",
            b"",
        ] {
            assert_eq!(
                encode_request(volume, 1, root, name),
                Err(ProtocolError::InvalidRequest)
            );
        }
        let wire = encode_request(volume, 1, root, b"HELLO.TXT").unwrap();
        let mut valid = wire;
        let copied = decode_request(&mut valid).unwrap();
        assert_eq!(copied.short_name, *b"HELLO   TXT");
        assert_eq!(copied.name, b"HELLO.TXT");
        for (offset, value) in [
            (7, b'2'),
            (TAG.len() + 16, 0),
            (TAG.len() + 96, 1),
            (TAG.len() + 104, 13),
            (REQUEST_BYTES - 1, 1),
        ] {
            let mut invalid = wire;
            invalid[offset] = value;
            assert!(decode_request(&mut invalid).is_err());
        }
        let mut bad = encode_response(Ok(5));
        bad[7] = b'2';
        assert_eq!(decode_response(&bad), Err(ProtocolError::InvalidResponse));
    }
}

pub fn encode_response(result: Result<u64, LookupError>) -> [u8; RESPONSE_BYTES] {
    let mut wire = [0; RESPONSE_BYTES];
    wire[..TAG.len()].copy_from_slice(TAG);
    wire[TAG.len()..].copy_from_slice(&encode_lookup_response(result));
    wire
}

pub fn decode_response(
    wire: &[u8; RESPONSE_BYTES],
) -> Result<Result<u64, LookupError>, ProtocolError> {
    if !is_v1(wire) {
        return Err(ProtocolError::InvalidResponse);
    }
    decode_lookup_response(
        wire[TAG.len()..]
            .try_into()
            .map_err(|_| ProtocolError::InvalidResponse)?,
    )
}
