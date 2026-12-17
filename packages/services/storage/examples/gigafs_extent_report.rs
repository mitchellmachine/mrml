//! Report logical ranges from an owned synthetic extent map.
#![no_std]

use mrml_storage::{ExtentKind, ExtentMap, ExtentRecord, LogicalExtent, LogicalExtentRangeError, StorageObjectId, VolumeHeader, VolumeId};

fn synthetic_extent_map() -> ExtentMap<3> {
    let volume = VolumeId::new([42; 16]).unwrap();
    let header = VolumeHeader::new(volume, 4096, 16, 1, 2).unwrap();
    let file = StorageObjectId::new(volume, 7).unwrap();
    let records = [
        ExtentRecord::data(file, 1, 0, 1, 8, [1; 32]).unwrap(),
        ExtentRecord::hole(file, 1, 1, 1).unwrap(),
        ExtentRecord::data(file, 1, 2, 1, 9, [2; 32]).unwrap(),
    ];
    ExtentMap::build(header, file, 1, 8197, &records).unwrap()
}

pub fn check_logical_extents() -> [LogicalExtent; 3] {
    let map = synthetic_extent_map();
    let rows = core::array::from_fn(|index| map.logical_extent(index).unwrap());
    assert_eq!(rows, [
        LogicalExtent { offset: 0, length: 4096, kind: ExtentKind::Data },
        LogicalExtent { offset: 4096, length: 4096, kind: ExtentKind::Hole },
        LogicalExtent { offset: 8192, length: 5, kind: ExtentKind::Data },
    ]);
    assert_eq!(map.logical_extent(rows.len()), None);

    let empty = ExtentMap::<0>::build(VolumeHeader::new(map.file().volume(), 4096, 16, 1, 2).unwrap(), map.file(), 1, 0, &[]).unwrap();
    assert_eq!(empty.logical_extent(0), None);

    let sentinel = LogicalExtent { offset: u64::MAX, length: 0, kind: ExtentKind::Hole };
    let mut clipped = [sentinel; 4];
    assert_eq!(map.logical_extents_in_range(4094, 4101, &mut clipped), Ok(3));
    assert_eq!(clipped, [
        LogicalExtent { offset: 4094, length: 2, kind: ExtentKind::Data },
        LogicalExtent { offset: 4096, length: 4096, kind: ExtentKind::Hole },
        LogicalExtent { offset: 8192, length: 3, kind: ExtentKind::Data },
        sentinel,
    ]);
    assert_eq!(map.logical_extents_in_range(4096, 4096, &mut clipped[..1]), Ok(1));
    assert_eq!(clipped[0], rows[1]);

    let before = clipped;
    assert_eq!(map.logical_extents_in_range(4096, 0, &mut clipped), Ok(0));
    assert_eq!(map.logical_extents_in_range(8197, 0, &mut []), Ok(0));
    assert_eq!(empty.logical_extents_in_range(0, 0, &mut []), Ok(0));
    assert_eq!(map.logical_extents_in_range(4094, 4101, &mut clipped[..2]),
        Err(LogicalExtentRangeError::Needed(3)));
    assert_eq!(map.logical_extents_in_range(8197, 1, &mut clipped),
        Err(LogicalExtentRangeError::OutOfRange));
    assert_eq!(map.logical_extents_in_range(8198, 0, &mut clipped),
        Err(LogicalExtentRangeError::OutOfRange));
    assert_eq!(map.logical_extents_in_range(u64::MAX, 1, &mut clipped),
        Err(LogicalExtentRangeError::Overflow));
    assert_eq!(clipped, before);
    rows
}

#[cfg(test)]
#[test]
fn adjacent_logical_queries_account_for_each_byte_once() {
    let map = synthetic_extent_map();
    let sentinel = LogicalExtent { offset: u64::MAX, length: 0, kind: ExtentKind::Hole };
    let mut rows = [sentinel; 3];

    // These adjacent half-open requests partition the file. Both split
    // points are inside extents, so each side must account for its share.
    let mut totals = (0, 0);
    for (offset, length, expected) in [
        (0, 4094, (4094, 0)),
        (4094, 4101, (5, 4096)),
        (8195, 2, (2, 0)),
    ] {
        let count = map.logical_extents_in_range(offset, length, &mut rows).unwrap();
        let mut end = offset;
        let (mut data, mut hole) = (0, 0);
        for row in &rows[..count] {
            assert_eq!(row.offset, end);
            end += row.length;
            match row.kind {
                ExtentKind::Data => data += row.length,
                ExtentKind::Hole => hole += row.length,
            }
        }
        assert_eq!(end, offset + length);
        assert_eq!((data, hole), expected);
        totals.0 += data;
        totals.1 += hole;
    }
    assert_eq!(totals, (4101, 4096));
    assert_eq!(totals.0 + totals.1, map.file_length());

    let previous = rows;
    assert_eq!(
        map.logical_extents_in_range(0, map.file_length(), &mut rows[..2]),
        Err(LogicalExtentRangeError::Needed(3))
    );
    assert_eq!(rows, previous);
}


#[cfg(any(unix, windows))]
extern crate std;

#[cfg(any(unix, windows))]
fn main() -> std::process::ExitCode {
    use std::{eprintln, println, process::ExitCode};

    let mut args = std::env::args().skip(1);
    const HELP: &str = "usage: gigafs_extent_report --report | --range OFFSET LENGTH | --summary OFFSET LENGTH | --summary-all | --summary-with-count OFFSET LENGTH\nReports logical ranges from an in-memory fixture only.\n--summary prints logical, data and hole byte counts for the selected range.\n--summary-all prints the same counts for the whole fixture.\n--summary-with-count adds the number of logical rows --range would print.";
    let mode = args.next();
    let (offset, length) = (args.next(), args.next());
    let map = synthetic_extent_map();
    let (mode, offset, length) = match (mode.as_deref(), offset, length) {
        (Some("--help"), None, None) => { println!("{HELP}"); return ExitCode::SUCCESS; }
        (Some("--report"), None, None) => {
            println!("in-memory extent fixture: object=7");
            for row in check_logical_extents() {
                println!("offset={} length={} kind={:?}", row.offset, row.length, row.kind);
            }
            return ExitCode::SUCCESS;
        }
        (Some("--summary-all"), None, None) => ("--summary", 0, map.file_length()),
        (Some(mode @ ("--range" | "--summary" | "--summary-with-count")), Some(offset), Some(length)) if args.next().is_none() => {
            let (Ok(offset), Ok(length)) = (offset.parse::<u64>(), length.parse::<u64>()) else {
                eprintln!("{HELP}");
                return ExitCode::FAILURE;
            };
            (mode, offset, length)
        }
        _ => {
            eprintln!("{HELP}");
            return ExitCode::FAILURE;
        }
    };
    let mut rows = [LogicalExtent { offset: 0, length: 0, kind: ExtentKind::Hole }; 3];
    let count = match map.logical_extents_in_range(offset, length, &mut rows) {
        Ok(count) => count,
        Err(error) => {
            eprintln!("gigafs_extent_report: {error:?}");
            return ExitCode::FAILURE;
        }
    };
    let selected = &rows[..count];
    if mode != "--range" {
        let mut data_bytes = 0;
        let mut hole_bytes = 0;
        for row in selected {
            match row.kind {
                ExtentKind::Data => data_bytes += row.length,
                ExtentKind::Hole => hole_bytes += row.length,
            }
        }
        let logical_bytes = data_bytes + hole_bytes;
        if mode == "--summary-with-count" {
            println!(
                "logical_bytes={logical_bytes} data_bytes={data_bytes} hole_bytes={hole_bytes} logical_rows={count}"
            );
        } else {
            println!("logical_bytes={logical_bytes} data_bytes={data_bytes} hole_bytes={hole_bytes}");
        }
    } else {
        for row in selected {
            println!("offset={} length={} kind={:?}", row.offset, row.length, row.kind);
        }
    }
    ExitCode::SUCCESS
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn range_report_keeps_adjacent_data_records_and_counts_holes_separately() {
        let volume = VolumeId::new([42; 16]).unwrap();
        let file = StorageObjectId::new(volume, 7).unwrap();
        let header = VolumeHeader::new(volume, 4096, 16, 1, 2).unwrap();
        let records = [
            ExtentRecord::data(file, 1, 0, 1, 8, [1; 32]).unwrap(),
            ExtentRecord::data(file, 1, 1, 1, 9, [2; 32]).unwrap(),
            ExtentRecord::hole(file, 1, 2, 1).unwrap(),
        ];
        let map = ExtentMap::<3>::build(header, file, 1, 8201, &records).unwrap();

        let sentinel = LogicalExtent { offset: u64::MAX, length: 0, kind: ExtentKind::Hole };
        let mut rows = [sentinel; 3];
        assert_eq!(
            map.logical_extents_in_range(4094, 4103, &mut rows[..2]),
            Err(LogicalExtentRangeError::Needed(3))
        );
        assert_eq!(rows, [sentinel; 3]);

        let count = map.logical_extents_in_range(4094, 4103, &mut rows).unwrap();
        assert_eq!(count, 3);
        assert_eq!(rows, [
            LogicalExtent { offset: 4094, length: 2, kind: ExtentKind::Data },
            LogicalExtent { offset: 4096, length: 4096, kind: ExtentKind::Data },
            LogicalExtent { offset: 8192, length: 5, kind: ExtentKind::Hole },
        ]);
        let (data, holes) = rows[..count].iter().fold((0, 0), |(data, holes), row| {
            match row.kind {
                ExtentKind::Data => (data + row.length, holes),
                ExtentKind::Hole => (data, holes + row.length),
            }
        });
        assert_eq!((data, holes, data + holes), (4098, 5, 4103));
    }
}
