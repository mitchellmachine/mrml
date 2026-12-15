//! Fabricated picker-read fixture shared by hosted and freestanding test wrappers.
//! This file is included by fixture wrappers only.

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ParentId(u8);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FileId(u8);

#[derive(Clone, Copy)]
pub struct Row<'a> {
    pub parent: ParentId,
    pub name: &'a [u8],
    pub id: FileId,
    pub bytes: [u8; 2],
}

#[derive(Clone, Copy)]
pub struct Request<'a> {
    pub parent: ParentId,
    pub name: &'a [u8],
    pub expected: FileId,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Outcome {
    Read { id: FileId, written: usize },
    Unavailable,
    IdentityMismatch,
    Capacity { needed: usize },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Observation {
    pub outcome: Outcome,
    pub provider_calls: usize,
}

const LEFT: ParentId = ParentId(1);
const RIGHT: ParentId = ParentId(2);
const OUTSIDE: ParentId = ParentId(3);
const L: FileId = FileId(1);
const R: FileId = FileId(2);
const X: FileId = FileId(3);
const NAME: &[u8] = b"Draft";

pub const ADMITTED_ROWS: [Row<'static>; 2] = [
    Row { parent: LEFT, name: NAME, id: L, bytes: [0x4c, 0x01] },
    Row { parent: RIGHT, name: NAME, id: R, bytes: [0x52, 0x02] },
];

// The outside binding exists in the oracle only. Its payload never enters the adapter.
pub const OUTSIDE_ROW: Row<'static> =
    Row { parent: OUTSIDE, name: NAME, id: X, bytes: [0x58, 0x03] };

pub const REQUESTS: [Request<'static>; 4] = [
    Request { parent: LEFT, name: NAME, expected: L },
    Request { parent: RIGHT, name: NAME, expected: R },
    Request { parent: OUTSIDE_ROW.parent, name: OUTSIDE_ROW.name, expected: OUTSIDE_ROW.id },
    Request { parent: LEFT, name: NAME, expected: R },
];

pub const SENTINEL: [u8; 2] = [0xa5; 2];
pub const EXPECTED_BYTES: [[u8; 2]; 4] = [[0x4c, 0x01], [0x52, 0x02], SENTINEL, SENTINEL];
pub const EXPECTED: [Observation; 4] = [
    Observation { outcome: Outcome::Read { id: L, written: 2 }, provider_calls: 1 },
    Observation { outcome: Outcome::Read { id: R, written: 2 }, provider_calls: 1 },
    Observation { outcome: Outcome::Unavailable, provider_calls: 0 },
    Observation { outcome: Outcome::IdentityMismatch, provider_calls: 0 },
];

fn read_payload(row: &Row<'_>, output: &mut [u8], provider_calls: &mut usize) -> usize {
    *provider_calls += 1;
    output[..row.bytes.len()].copy_from_slice(&row.bytes);
    row.bytes.len()
}

/// Runs the shared guide vector against caller-admitted rows and bounded outputs.
/// The fixture caller supplies unique parent/name pairs and distinct identities.
fn run<const N: usize>(admitted: &[Row<'_>], outputs: &mut [[u8; N]; 4]) -> [Observation; 4] {
    core::array::from_fn(|index| {
        let request = REQUESTS[index];
        let mut provider_calls = 0;
        let binding = admitted
            .iter()
            .find(|row| row.parent == request.parent && row.name == request.name);
        let outcome = match binding {
            None => Outcome::Unavailable,
            Some(row) if row.id != request.expected => Outcome::IdentityMismatch,
            Some(row) if N < row.bytes.len() => Outcome::Capacity { needed: row.bytes.len() },
            Some(row) => Outcome::Read {
                id: row.id,
                written: read_payload(row, &mut outputs[index], &mut provider_calls),
            },
        };
        Observation { outcome, provider_calls }
    })
}

/// Check exact-fit reads and one-byte-short refusals from the same vector.
pub fn matches_expected(admitted: &[Row<'_>]) -> bool {
    let mut exact = [SENTINEL; 4];
    let exact_result = run(admitted, &mut exact);

    let mut short = [[SENTINEL[0]; 1]; 4];
    let short_result = run(admitted, &mut short);
    let capacity = Observation { outcome: Outcome::Capacity { needed: 2 }, provider_calls: 0 };

    exact_result == EXPECTED
        && exact == EXPECTED_BYTES
        && short_result == [capacity, capacity, EXPECTED[2], EXPECTED[3]]
        && short == [[SENTINEL[0]; 1]; 4]
}

#[cfg(test)]
#[test]
fn fabricated_picker_reads_match_admitted_bindings() {
    assert!(matches_expected(&ADMITTED_ROWS));
}
