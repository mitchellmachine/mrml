//! Offline link-version fixture. The local offer models 4 and 5 only.
//! <https://spec.torproject.org/tor-spec/cell-packet-format.html>
//! <https://spec.torproject.org/tor-spec/negotiating-channels.html#negotiating-versions-with-versions-cells>
#![forbid(unsafe_code)]

const VERSIONS: u8 = 7;
const OFFER: [u8; 9] = [0, 0, VERSIONS, 0, 4, 0, 4, 0, 5];
// Fixture resource policy: accept up to 32 peer versions.
const MAX_BODY: usize = 64;
const INITIAL_CIRCUIT_ID_LEN: usize = 2;
const INITIAL_HEADER_LEN: usize = INITIAL_CIRCUIT_ID_LEN + 3;

#[derive(Debug, PartialEq, Eq)]
pub enum Error {
    Malformed,
    OfferTooLarge,
    NoCommonVersion,
}

/// The codec consumes exactly one complete cell per call.
fn body(cell: &[u8], id_width: usize) -> Result<&[u8], Error> {
    let header_len = id_width + 3;
    let header = cell.get(..header_len).ok_or(Error::Malformed)?;
    if header[..id_width].iter().any(|&byte| byte != 0) || header[id_width] != VERSIONS {
        return Err(Error::Malformed);
    }
    let len = usize::from(u16::from_be_bytes([
        header[id_width + 1],
        header[id_width + 2],
    ]));
    if len > MAX_BODY {
        return Err(Error::OfferTooLarge);
    }
    let payload = &cell[header_len..];
    if len != payload.len() || len == 0 || len % 2 != 0 {
        return Err(Error::Malformed);
    }
    Ok(payload)
}

pub const fn initial_offer() -> [u8; 9] {
    OFFER
}

#[derive(Debug, PartialEq, Eq)]
pub struct Negotiated(u16);

impl Negotiated {
    pub fn from_initial(cell: &[u8]) -> Result<Self, Error> {
        body(cell, INITIAL_CIRCUIT_ID_LEN)?
            .chunks_exact(2)
            .map(|pair| u16::from_be_bytes([pair[0], pair[1]]))
            .filter(|version| matches!(version, 4 | 5))
            .max()
            .map(Self)
            .ok_or(Error::NoCommonVersion)
    }

    pub fn version(&self) -> u16 {
        self.0
    }

    /// Both modeled versions use four-byte circuit IDs from here onward.
    pub fn discard_later_versions(&self, cell: &[u8]) -> Result<(), Error> {
        body(cell, 4).map(|_| ())
    }
}

/// Caller storage for the five-byte initial header and at most 64 offer bytes.
pub const INITIAL_OFFER_CAPACITY: usize = INITIAL_HEADER_LEN + MAX_BODY;

/// Failure while collecting a single initial VERSIONS offer.
#[derive(Debug, PartialEq, Eq)]
pub enum InitialOfferError {
    /// This reader already completed or returned an offer error.
    AlreadyFinished,
    /// The first offer failed validation or exceeded the buffer limit.
    Offer(Error),
}

/// Incrementally buffers one initial VERSIONS cell in caller-owned storage.
///
/// The caller retains any bytes that follow the offer. The selected version
/// determines framing for those bytes. Authentication and circuit admission
/// remain with the transport owner.
pub struct InitialOffer<'a> {
    storage: &'a mut [u8; INITIAL_OFFER_CAPACITY],
    received: usize,
    finished: bool,
}

impl<'a> InitialOffer<'a> {
    pub fn new(storage: &'a mut [u8; INITIAL_OFFER_CAPACITY]) -> Self {
        Self {
            storage,
            received: 0,
            finished: false,
        }
    }

    /// On `Ok(None)`, the chunk has been consumed into the incomplete offer.
    /// On `Ok(Some(_))`, `input` begins at the first byte after the offer.
    /// Once this method completes or returns an offer error, later calls
    /// return [InitialOfferError::AlreadyFinished] and leave input untouched.
    pub fn receive(&mut self, input: &mut &[u8]) -> Result<Option<Negotiated>, InitialOfferError> {
        if self.finished {
            return Err(InitialOfferError::AlreadyFinished);
        }

        self.fill_through(INITIAL_HEADER_LEN, input);
        if self.received < INITIAL_HEADER_LEN {
            return Ok(None);
        }

        // Read only the length for buffering. The codec validates the cell.
        let body_len = u16::from_be_bytes([self.storage[3], self.storage[4]]);
        let end = INITIAL_HEADER_LEN + usize::from(body_len);
        if end > self.storage.len() {
            self.finished = true;
            return Err(InitialOfferError::Offer(Error::OfferTooLarge));
        }
        self.fill_through(end, input);
        if self.received < end {
            return Ok(None);
        }
        self.finished = true;
        Negotiated::from_initial(&self.storage[..end])
            .map(Some)
            .map_err(InitialOfferError::Offer)
    }

    fn fill_through(&mut self, end: usize, input: &mut &[u8]) {
        let count = end.saturating_sub(self.received).min(input.len());
        let (prefix, remainder) = input.split_at(count);
        let next = self.received + count;
        self.storage[self.received..next].copy_from_slice(prefix);
        self.received = next;
        *input = remainder;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn initial_offer_and_maximum_intersection() {
        assert_eq!(initial_offer(), [0, 0, 7, 0, 4, 0, 4, 0, 5]);
        assert_eq!(
            Negotiated::from_initial(&[0, 0, 7, 0, 8, 0, 5, 1, 4, 0, 4, 0, 5])
                .unwrap()
                .version(),
            5
        );
        assert_eq!(
            Negotiated::from_initial(&[0, 0, 7, 0, 2, 1, 4]),
            Err(Error::NoCommonVersion)
        );
    }

    #[test]
    fn later_offer_uses_wide_header_and_preserves_selection() {
        for version in [4, 5] {
            let state = Negotiated::from_initial(&[0, 0, 7, 0, 2, 0, version]).unwrap();
            assert_eq!(
                state.discard_later_versions(&[0, 0, 0, 0, 7, 0, 2, 0, 9]),
                Ok(())
            );
            assert_eq!(state.discard_later_versions(&OFFER), Err(Error::Malformed));
            assert_eq!(state.version(), u16::from(version));
        }
    }

    #[test]
    fn frame_must_be_exact() {
        for end in 0..OFFER.len() {
            assert_eq!(
                Negotiated::from_initial(&OFFER[..end]),
                Err(Error::Malformed)
            );
        }
        for frame in [
            &[0, 1, 7, 0, 2, 0, 4][..],
            &[0, 0, 8, 0, 2, 0, 4],
            &[0, 0, 7, 0, 1, 4],
            &[0, 0, 7, 0, 0],
            &[0, 0, 7, 0, 2, 0, 4, 0],
            &[0, 0, 0, 0, 7, 0, 2, 0, 4],
        ] {
            assert_eq!(Negotiated::from_initial(frame), Err(Error::Malformed));
        }
    }

    #[test]
    fn local_limit() {
        let mut frame = [0; 69];
        frame[..7].copy_from_slice(&[0, 0, 7, 0, 64, 0, 4]);
        assert_eq!(Negotiated::from_initial(&frame).unwrap().version(), 4);
        assert_eq!(
            Negotiated::from_initial(&[0, 0, 7, 0, 66]),
            Err(Error::OfferTooLarge)
        );
    }
}
