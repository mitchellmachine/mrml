//! Standalone test-only wire prototype for the PE Storage COW diagnostic.
//! A decoded record reports an outcome. The runner must establish fresh
//! execution and terminal completion separately.
#![no_std]
#![cfg(any(test, feature = "cow-probe-entry"))]

const MARKER: &[u8; 8] = b"MRMLCOW\0";
const VERSION: u8 = 1;
pub const RECORD_LEN: usize = 12;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum Stage {
    Open = 1,
    Original = 2,
    Successor = 3,
    Retirement = 4,
}

#[derive(Debug, PartialEq, Eq)]
pub enum Outcome {
    Success,
    Failed(Stage),
}

#[derive(Debug, PartialEq, Eq)]
pub enum DecodeError {
    Length,
    Marker,
    Version,
    Fields,
}

impl Outcome {
    fn encode(self) -> [u8; RECORD_LEN] {
        let mut bytes = [0; RECORD_LEN];
        bytes[..MARKER.len()].copy_from_slice(MARKER);
        bytes[8] = VERSION;
        if let Self::Failed(stage) = self {
            bytes[9] = 1;
            bytes[10] = stage as u8;
        }
        bytes
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, DecodeError> {
        let bytes: &[u8; RECORD_LEN] = bytes.try_into().map_err(|_| DecodeError::Length)?;
        if &bytes[..8] != MARKER {
            return Err(DecodeError::Marker);
        }
        if bytes[8] != VERSION {
            return Err(DecodeError::Version);
        }
        match (bytes[9], bytes[10], bytes[11]) {
            (0, 0, 0) => Ok(Self::Success),
            (1, 1, 0) => Ok(Self::Failed(Stage::Open)),
            (1, 2, 0) => Ok(Self::Failed(Stage::Original)),
            (1, 3, 0) => Ok(Self::Failed(Stage::Successor)),
            (1, 4, 0) => Ok(Self::Failed(Stage::Retirement)),
            _ => Err(DecodeError::Fields),
        }
    }
}

#[test]
fn known_records_and_round_trips() {
    assert_eq!(Outcome::decode(b"MRMLCOW\0\x01\0\0\0"), Ok(Outcome::Success));
    assert_eq!(Outcome::decode(b"MRMLCOW\0\x01\x01\x04\0"), Ok(Outcome::Failed(Stage::Retirement)));
    for stage in [Stage::Open, Stage::Original, Stage::Successor, Stage::Retirement] {
        assert_eq!(Outcome::decode(&Outcome::Failed(stage).encode()), Ok(Outcome::Failed(stage)));
    }
    assert_eq!(Outcome::decode(&Outcome::Success.encode()), Ok(Outcome::Success));
}

#[test]
fn rejects_incomplete_or_unrelated_results() {
    let record = Outcome::Success.encode();
    for length in 0..RECORD_LEN {
        assert_eq!(Outcome::decode(&record[..length]), Err(DecodeError::Length));
    }
    assert_eq!(Outcome::decode(&[0; RECORD_LEN + 1]), Err(DecodeError::Length));
    assert_eq!(Outcome::decode(&[0x51]), Err(DecodeError::Length));
    assert_eq!(Outcome::decode(&[0x52]), Err(DecodeError::Length));
    for marker in [b"FAT32:OK", b"BLOCK:OK"] {
        let mut foreign = record;
        foreign[..8].copy_from_slice(marker);
        assert_eq!(Outcome::decode(&foreign), Err(DecodeError::Marker));
    }
}

#[test]
fn rejects_unknown_version_and_noncanonical_fields() {
    let mut record = Outcome::Success.encode();
    record[8] = 2;
    assert_eq!(Outcome::decode(&record), Err(DecodeError::Version));
    for fields in [[0, 1, 0], [1, 0, 0], [1, 5, 0], [2, 0, 0], [0, 0, 1]] {
        let mut record = Outcome::Success.encode();
        record[9..].copy_from_slice(&fields);
        assert_eq!(Outcome::decode(&record), Err(DecodeError::Fields));
    }
}


/// Runs the guest-local assertion sequence before attempting one terminal write.
/// An assertion failure never reaches the sink. The runner handles an abnormal
/// exit separately from a complete record.
pub fn exercise_and_report<E>(
    sink: impl FnOnce([u8; RECORD_LEN]) -> Result<(), E>,
) -> Result<(), E> {
    cow_exercise::exercise_guest_local_cow();
    sink(Outcome::Success.encode())
}

#[test]
fn actual_cow_entry_delivers_one_exact_success() {
    let mut received = None;
    assert_eq!(exercise_and_report(|record| {
        received = Some(record);
        Ok::<(), ()>(())
    }), Ok(()));
    assert_eq!(received, Some(*b"MRMLCOW\0\x01\0\0\0"));
}

#[test]
fn actual_cow_entry_propagates_sink_refusal() {
    assert_eq!(exercise_and_report(|record| {
        assert_eq!(Outcome::decode(&record), Ok(Outcome::Success));
        Err("sink unavailable")
    }), Err("sink unavailable"));
}