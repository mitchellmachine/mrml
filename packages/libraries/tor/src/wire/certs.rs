//! Offline responder CERTS framing for link versions 4 and 5.
//! https://spec.torproject.org/tor-spec/negotiating-channels.html#certs-cells
#![forbid(unsafe_code)]

#[derive(Debug, PartialEq, Eq)]
pub struct UnverifiedResponderCerts<'a> {
    pub identity_to_signing: &'a [u8],
    pub signing_to_tls: &'a [u8],
}

#[derive(Debug, PartialEq, Eq)]
pub enum Error {
    Frame,
    Record,
    DuplicateType,
    MissingResponderRecord,
}

/// Takes exactly one negotiated-width cell. The wire length and record count
/// bound work to 65535 payload bytes and 255 records. Payloads remain borrowed.
pub fn select(cell: &[u8]) -> Result<UnverifiedResponderCerts<'_>, Error> {
    let [0, 0, 0, 0, 129, hi, lo, body @ ..] = cell else {
        return Err(Error::Frame);
    };
    if body.len() != usize::from(u16::from_be_bytes([*hi, *lo])) {
        return Err(Error::Frame);
    }
    let (&count, mut rest) = body.split_first().ok_or(Error::Record)?;
    let mut seen = [false; 256];
    let mut identity_to_signing = None;
    let mut signing_to_tls = None;
    for _ in 0..count {
        let [kind, hi, lo, data @ ..] = rest else {
            return Err(Error::Record);
        };
        let (encoded, remaining) = data
            .split_at_checked(usize::from(u16::from_be_bytes([*hi, *lo])))
            .ok_or(Error::Record)?;
        if core::mem::replace(&mut seen[usize::from(*kind)], true) {
            return Err(Error::DuplicateType);
        }
        match kind {
            4 => identity_to_signing = Some(encoded),
            5 => signing_to_tls = Some(encoded),
            _ => (),
        }
        rest = remaining;
    }
    // The declared records end here. Remaining in-cell bytes are padding.
    Ok(UnverifiedResponderCerts {
        identity_to_signing: identity_to_signing.ok_or(Error::MissingResponderRecord)?,
        signing_to_tls: signing_to_tls.ok_or(Error::MissingResponderRecord)?,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{vec, vec::Vec};
    fn frame(body: &[u8]) -> Vec<u8> {
        let mut cell = vec![0, 0, 0, 0, 129];
        cell.extend(u16::try_from(body.len()).unwrap().to_be_bytes());
        cell.extend(body);
        cell
    }

    #[test]
    fn selects_by_type_and_ignores_only_in_cell_tail() {
        let mut cell = frame(&[3, 5, 0, 2, 11, 12, 250, 0, 0, 4, 0, 1, 13, 4, 0, 0]);
        let records = select(&cell).unwrap();
        assert_eq!(records.signing_to_tls, &[11, 12]);
        assert_eq!(records.identity_to_signing, &[13]);
        cell.push(0);
        assert_eq!(select(&cell), Err(Error::Frame));
    }
    #[test]
    fn checks_every_declared_record() {
        for kind in [4, 5, 250] {
            let mut body = vec![4, 4, 0, 1, 1, 5, 0, 1, 2, 250, 0, 0];
            body.extend([kind, 0, 0]);
            assert_eq!(select(&frame(&body)), Err(Error::DuplicateType));
        }
        for body in [&[][..], &[1, 4], &[1, 5, 0, 2, 1], &[3, 4, 0, 0, 5, 0, 0]] {
            assert_eq!(select(&frame(body)), Err(Error::Record));
        }
        assert_eq!(
            select(&frame(&[1, 4, 0, 1, 9, 5, 0, 0])),
            Err(Error::MissingResponderRecord)
        );
    }
    #[test]
    fn exact_header_and_big_endian_length() {
        let mut body = vec![2, 4, 1, 0];
        body.resize(260, 8);
        body.extend([5, 0, 1, 7]);
        let cell = frame(&body);
        assert_eq!(select(&cell).unwrap().identity_to_signing.len(), 256);
        for end in 0..cell.len() {
            assert_eq!(select(&cell[..end]), Err(Error::Frame));
        }
        for index in [0, 3, 4] {
            let mut bad = cell.clone();
            bad[index] ^= 1;
            assert_eq!(select(&bad), Err(Error::Frame));
        }
    }
}
