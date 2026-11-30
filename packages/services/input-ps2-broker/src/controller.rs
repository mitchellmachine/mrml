//! i8042 streaming over a platform-issued controller claim. No discovery
//! result alone permits port reads or acquires controller ownership.

use super::{ControllerSource, OBF, Sample, discovery::KeyboardDiscovery};

/// Platform projection of the exclusive i8042 streaming lease. The backend
/// must check ownership for each operation and serialize the pair with all
/// controller users. It may read only status 0x64 and data 0x60; it cannot
/// send commands. Revocation, command phase, or transport failure must be
/// returned as an error rather than an empty queue.
pub trait ClaimedController {
    type Error;

    /// Capture at most one status/data pair under one live claim. Read data
    /// only if status indicated OBF. Return None only for an empty buffer.
    fn next_stream_byte(&mut self) -> Result<Option<(u8, u8)>, Self::Error>;
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ControllerError<E> {
    Transport(E),
    InvalidObservation,
    Stopped,
}

pub struct StreamingController<'a, T> {
    claim: &'a mut T,
    stopped: bool,
}

impl<'a, T: ClaimedController> StreamingController<'a, T> {
    /// Enforce namespace corroboration independently of the ownership claim.
    /// This function does not probe, reset or change translation mode.
    pub fn bind(discovery: KeyboardDiscovery, claim: &'a mut T) -> Option<Self> {
        (discovery == KeyboardDiscovery::AcpiPnpKeyboard).then_some(Self {
            claim,
            stopped: false,
        })
    }
}

impl<T: ClaimedController> ControllerSource for StreamingController<'_, T> {
    type Error = ControllerError<T::Error>;

    fn next(&mut self) -> Result<Option<Sample>, Self::Error> {
        if self.stopped {
            return Err(ControllerError::Stopped);
        }
        let result = match self.claim.next_stream_byte() {
            Ok(None) => Ok(None),
            Ok(Some((status, data))) if status & OBF != 0 => {
                Ok(Some(Sample::Stream { status, data }))
            }
            Ok(Some(_)) => Err(ControllerError::InvalidObservation),
            Err(error) => Err(ControllerError::Transport(error)),
        };
        if result.is_err() {
            self.stopped = true;
        }
        result
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{InputByte, Ps2Broker};

    struct Claim<'a>(&'a [Result<Option<(u8, u8)>, ()>]);

    impl ClaimedController for Claim<'_> {
        type Error = ();
        fn next_stream_byte(&mut self) -> Result<Option<(u8, u8)>, ()> {
            let Some((front, rest)) = self.0.split_first() else {
                return Ok(None);
            };
            self.0 = rest;
            *front
        }
    }

    #[test]
    fn needs_exact_discovery_and_keeps_verified_stream() {
        let mut claim = Claim(&[Ok(Some((OBF, 0x1c))), Ok(None)]);
        assert!(StreamingController::bind(KeyboardDiscovery::ControllerOnly, &mut claim).is_none());
        let mut source =
            StreamingController::bind(KeyboardDiscovery::AcpiPnpKeyboard, &mut claim).unwrap();
        let mut broker = Ps2Broker::<4>::default();
        assert_eq!(broker.poll(&mut source), Ok(1));
        assert_eq!(broker.next_keyboard(), Some(InputByte::Data(0x1c)));
    }

    #[test]
    fn failed_or_inconsistent_read_discards_buffer_and_cannot_resume() {
        for (bad, expected) in [
            (Ok(Some((0, 0x1c))), ControllerError::InvalidObservation),
            (Err(()), ControllerError::Transport(())),
        ] {
            let mut claim = Claim(&[Ok(Some((OBF, 0x12))), bad, Ok(Some((OBF, 0x1c)))]);
            let mut source =
                StreamingController::bind(KeyboardDiscovery::AcpiPnpKeyboard, &mut claim).unwrap();
            let mut broker = Ps2Broker::<4>::default();
            assert_eq!(broker.poll(&mut source), Err(expected));
            assert_eq!(broker.next_keyboard(), Some(InputByte::Gap));
            assert_eq!(broker.next_keyboard(), None);
            assert_eq!(source.next(), Err(ControllerError::Stopped));
        }
    }
}
