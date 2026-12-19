//! Fixed-size scratch files for the offline two-pack traversal fixture.

use super::{
    FORMAT, Limits, OFFLINE_LIMITS, PairBytes, Refusal, Repository, RepositoryError, check,
    candidate_statement, check_bounded, parse_snapshot_inventory,
};
use crate::{BlobPlacement, Fixture, HEAD};
use mrml_git::{FullRefName, RetainedFixturePack};
use mrml_git_core::{ObjectId, ObjectKind, PackError, parse_pack_with_index_bounded};
use mrml_runtime::FileError;
use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

const RECORD_BYTES: usize = 21;

struct Slots {
    file: File,
    len: usize,
    limit: usize,
}

impl Slots {
    fn create(path: &Path, limit: usize) -> Result<Self, RepositoryError> {
        assert!((1..=4).contains(&limit));
        let file = OpenOptions::new().read(true).write(true).create_new(true)
            .open(path).map_err(|_| FileError::OpenFailed)?;
        Ok(Self { file, len: 0, limit })
    }

    fn push(&mut self, id: ObjectId, kind: Option<ObjectKind>) -> Result<(), RepositoryError> {
        if self.len == self.limit {
            return Err(RepositoryError::TooManyFiles);
        }
        let mut record = [0; RECORD_BYTES];
        record[..20].copy_from_slice(id.as_bytes());
        record[20] = match kind {
            None => 0,
            Some(ObjectKind::Commit) => 1,
            Some(ObjectKind::Tree) => 2,
            Some(ObjectKind::Blob) => 3,
            Some(ObjectKind::Tag) => 4,
        };
        self.file.seek(SeekFrom::Start((self.len * RECORD_BYTES) as u64))
            .map_err(|_| FileError::SeekFailed)?;
        self.file.write_all(&record).map_err(|_| FileError::WriteFailed)?;
        self.len += 1;
        Ok(())
    }

    fn read(&mut self, index: usize) -> Result<(ObjectId, Option<ObjectKind>), RepositoryError> {
        assert!(index < self.len);
        let mut record = [0; RECORD_BYTES];
        self.file.seek(SeekFrom::Start((index * RECORD_BYTES) as u64))
            .map_err(|_| FileError::SeekFailed)?;
        self.file.read_exact(&mut record).map_err(|_| FileError::ReadFailed)?;
        let id = ObjectId::from_bytes(FORMAT, &record[..20])
            .ok_or(RepositoryError::InvalidReference)?;
        let kind = match record[20] {
            0 => None,
            1 => Some(ObjectKind::Commit),
            2 => Some(ObjectKind::Tree),
            3 => Some(ObjectKind::Blob),
            4 => Some(ObjectKind::Tag),
            _ => return Err(RepositoryError::InvalidReference),
        };
        Ok((id, kind))
    }

    fn pop(&mut self) -> Result<Option<(ObjectId, Option<ObjectKind>)>, RepositoryError> {
        if self.len == 0 {
            return Ok(None);
        }
        let index = self.len - 1;
        let record = self.read(index)?;
        self.file.set_len((index * RECORD_BYTES) as u64)
            .map_err(|_| FileError::WriteFailed)?;
        self.len = index;
        Ok(Some(record))
    }

    fn contains(&mut self, needle: ObjectId) -> Result<bool, RepositoryError> {
        for index in 0..self.len {
            if self.read(index)?.0 == needle {
                return Ok(true);
            }
        }
        Ok(false)
    }
}

fn seed_frontier(
    roots: &[(FullRefName, ObjectId)],
    frontier: &mut Slots,
) -> Result<(), RepositoryError> {
    for (name, id) in roots.iter().rev() {
        let kind = name.as_str().starts_with("refs/heads/").then_some(ObjectKind::Commit);
        frontier.push(*id, kind)?;
    }
    Ok(())
}

// A successful step leaves no object body in flight. A failed step invalidates
// this disposable traversal, since it can already have changed both files.
fn visit_next<Body: AsRef<[u8]>>(
    frontier: &mut Slots,
    visited: &mut Slots,
    load: &mut impl FnMut(ObjectId) -> Result<(ObjectKind, Body), RepositoryError>,
) -> Result<bool, RepositoryError> {
    let Some((id, expected_kind)) = frontier.pop()? else {
        return Ok(false);
    };
    let (kind, contents) = load(id)?;
    if expected_kind.is_some_and(|expected| expected != kind) {
        return Err(RepositoryError::InvalidReference);
    }
    if !visited.contains(id)? {
        if visited.len == visited.limit {
            return Err(RepositoryError::TooManyFiles);
        }
        Repository::visit_offline_fixture_links(
            FORMAT,
            kind,
            contents.as_ref(),
            visited.limit - visited.len,
            |child, kind| frontier.push(child, kind),
        )?;
        visited.push(id, Some(kind))?;
    }
    Ok(true)
}

fn traverse<Body: AsRef<[u8]>>(
    roots: &[(FullRefName, ObjectId)],
    frontier: &mut Slots,
    visited: &mut Slots,
    mut load: impl FnMut(ObjectId) -> Result<(ObjectKind, Body), RepositoryError>,
) -> Result<(), RepositoryError> {
    seed_frontier(roots, frontier)?;
    while visit_next(frontier, visited, &mut load)? {}
    Ok(())
}

#[test]
#[ignore = "run with an absolute nonexistent disposable frontier directory"]
fn file_frontier_matches_memory_and_refuses_short_caps() {
    let root = PathBuf::from(std::env::var_os("MRML_GITD_FRONTIER_ROOT").unwrap());
    assert!(root.is_absolute());
    fs::create_dir(&root).unwrap();
    let active = Fixture::new();
    let active_records = [active.first.record(), active.second.record()];
    let active_selection = active.candidate(&active_records);
    let before = check(&active_selection, &[active.first.bytes(), active.second.bytes()]).unwrap();
    let selected = root.join("selected.statement");
    fs::write(&selected, before.statement.as_bytes()).unwrap();

    let pending = Fixture::at_generation(BlobPlacement::CommitPack, true);
    let records = [pending.first.record(), pending.second.record()];
    let candidate = pending.candidate(&records);
    let checked = check(&candidate, &[pending.first.bytes(), pending.second.bytes()]).unwrap();
    let (_, roots) = parse_snapshot_inventory(FORMAT, &pending.refs, std::str::from_utf8(HEAD).unwrap()).unwrap();
    assert_eq!(roots.len(), 2);
    assert_eq!(checked.reachable, 4);

    let mut frontier = Slots::create(&root.join("frontier"), 3).unwrap();
    let mut visited = Slots::create(&root.join("visited"), 4).unwrap();
    let load = |id| {
        let object = checked.decoded.get(&id).ok_or(RepositoryError::ReferenceMissing)?;
        Ok((object.kind, &object.contents[..]))
    };
    traverse(&roots, &mut frontier, &mut visited, load).unwrap();
    assert_eq!(visited.len, checked.reachable);
    let ids: BTreeSet<_> = (0..visited.len).map(|slot| visited.read(slot).unwrap().0).collect();
    assert_eq!(ids, checked.reachable_ids);
    assert_eq!(frontier.file.metadata().unwrap().len(), 0);
    assert_eq!(visited.file.metadata().unwrap().len(), 4 * RECORD_BYTES as u64);
    println!("frontier_limit=3 visited_limit=4 reachable={}", visited.len);
    for id in ids {
        println!("reachable_id={}", id.to_hex());
    }

    let mut frontier = Slots::create(&root.join("short-frontier"), 2).unwrap();
    let mut visited = Slots::create(&root.join("short-frontier-visited"), 4).unwrap();
    assert!(matches!(traverse(&roots, &mut frontier, &mut visited, load), Err(RepositoryError::TooManyFiles)));
    assert_eq!(frontier.len, 2);
    assert_eq!(visited.len, 0);
    assert_eq!(frontier.file.metadata().unwrap().len(), 2 * RECORD_BYTES as u64);
    assert_eq!(fs::read(&selected).unwrap(), before.statement.as_bytes());
    println!("frontier_limit=2 result=refused selected_generation=2");

    let mut frontier = Slots::create(&root.join("short-visited-frontier"), 3).unwrap();
    let mut visited = Slots::create(&root.join("short-visited"), 3).unwrap();
    assert!(matches!(traverse(&roots, &mut frontier, &mut visited, load), Err(RepositoryError::TooManyFiles)));
    assert_eq!(visited.len, 3);
    assert_eq!(visited.file.metadata().unwrap().len(), 3 * RECORD_BYTES as u64);
    assert_eq!(fs::read(&selected).unwrap(), before.statement.as_bytes());
    println!("visited_limit=3 result=refused selected_generation=2");
}

fn write_fixture_pack(path: &Path, bytes: &[u8]) -> mrml_runtime::File {
    let mut pack = mrml_runtime::File::create_new_read_write(path.to_str().unwrap()).unwrap();
    pack.write_all(bytes).unwrap();
    pack
}

fn retained_pair(pack_path: &Path, extent_path: &Path, bytes: PairBytes<'_>) -> RetainedFixturePack {
    RetainedFixturePack::verify(
        write_fixture_pack(pack_path, bytes.pack), bytes.index, extent_path,
    ).unwrap()
}

#[test]
#[ignore = "run with an absolute nonexistent disposable frontier directory"]
fn retained_bodies_match_memory_and_refuse_short_read_budget() {
    let root = PathBuf::from(std::env::var_os("MRML_GITD_FRONTIER_ROOT").unwrap());
    assert!(root.is_absolute());
    fs::create_dir(&root).unwrap();

    let active = Fixture::new();
    let active_records = [active.first.record(), active.second.record()];
    let before = check(
        &active.candidate(&active_records),
        &[active.first.bytes(), active.second.bytes()],
    ).unwrap().statement;
    let selected = root.join("selected.statement");
    fs::write(&selected, before.as_bytes()).unwrap();

    let pending = Fixture::at_generation(BlobPlacement::CommitPack, true);
    let pairs = [pending.first.bytes(), pending.second.bytes()];
    let records = [pending.first.record(), pending.second.record()];
    let (_, roots) = parse_snapshot_inventory(
        FORMAT, &pending.refs, std::str::from_utf8(HEAD).unwrap(),
    ).unwrap();
    let expected: BTreeMap<_, _> = {
        let checked = check(&pending.candidate(&records), &pairs).unwrap();
        checked.reachable_ids.iter().map(|id| (*id, checked.decoded[id].kind)).collect()
    };
    // The oracle above has been dropped. Traversal retains only the
    // verified extent catalogs and one loaded body at a time.
    let mut retained = [
        retained_pair(&root.join("first.pack"), &root.join("first.extents"), pairs[0]),
        retained_pair(&root.join("second.pack"), &root.join("second.extents"), pairs[1]),
    ];
    assert_eq!(expected.len(), 4);
    const EXACT_READS: usize = 6;
    const WORK: u64 = 16 * 1024;
    for read_limit in [EXACT_READS, EXACT_READS - 1] {
        let mut reads = read_limit;
        let mut work = WORK;
        let mut frontier = Slots::create(&root.join(format!("frontier-{read_limit}")), 3).unwrap();
        let mut visited = Slots::create(&root.join(format!("visited-{read_limit}")), 4).unwrap();
        let result = traverse(&roots, &mut frontier, &mut visited, |id| {
            for pack in &mut retained {
                if let Some(body) = pack.read(id, &mut reads, &mut work)? {
                    return Ok(body);
                }
            }
            Err(RepositoryError::ReferenceMissing)
        });
        assert_eq!(reads, 0);
        assert_eq!(fs::read(&selected).unwrap(), before.as_bytes());
        if read_limit == EXACT_READS {
            result.unwrap();
            let actual: BTreeMap<_, _> = (0..visited.len).map(|slot| {
                let (id, kind) = visited.read(slot).unwrap();
                (id, kind.unwrap())
            }).collect();
            assert_eq!(actual, expected);
            println!("read_limit={read_limit} reachable={} read_work={}", actual.len(), WORK - work);
            for (id, kind) in actual {
                println!("reachable_id={} kind={}", id.to_hex(), kind.name());
            }
        } else {
            assert!(matches!(result, Err(RepositoryError::Pack(PackError::TooLarge))));
            assert!(work > 0);
            println!("read_limit={read_limit} result=refused selected_generation=2");
        }
    }
}

// Counts copied from the live fixture, with no record IDs or retained handles.
fn frontier_progress_record(
    frontier: &Slots,
    visited: &Slots,
    reads: usize,
    work: u64,
) -> String {
    format!(
        "offline-fixture-frontier-v1 pending_records={} visited_records={} \
         body_reads_remaining={reads} body_work_units_remaining={work} restart=disabled",
        frontier.len, visited.len,
    )
}

#[test]
#[ignore = "run with an absolute nonexistent disposable frontier directory"]
fn retained_frontier_pause_keeps_read_budget() {
    let root = PathBuf::from(std::env::var_os("MRML_GITD_FRONTIER_ROOT").unwrap());
    assert!(root.is_absolute());
    fs::create_dir(&root).unwrap();

    let active = Fixture::new();
    let active_records = [active.first.record(), active.second.record()];
    let before = check(
        &active.candidate(&active_records),
        &[active.first.bytes(), active.second.bytes()],
    ).unwrap().statement;
    let selected = root.join("selected.statement");
    fs::write(&selected, before.as_bytes()).unwrap();

    let pending = Fixture::at_generation(BlobPlacement::CommitPack, true);
    let pairs = [pending.first.bytes(), pending.second.bytes()];
    let records = [pending.first.record(), pending.second.record()];
    let candidate = pending.candidate(&records);
    let (_, roots) = parse_snapshot_inventory(
        FORMAT, &pending.refs, std::str::from_utf8(HEAD).unwrap(),
    ).unwrap();
    let expected: BTreeMap<_, _> = {
        let checked = check(&candidate, &pairs).unwrap();
        checked.reachable_ids.iter().map(|id| (*id, checked.decoded[id].kind)).collect()
    };
    assert_eq!(expected.len(), 4);

    let mut retained = [
        retained_pair(&root.join("first.pack"), &root.join("first.extents"), pairs[0]),
        retained_pair(&root.join("second.pack"), &root.join("second.extents"), pairs[1]),
    ];

    const EXACT_READS: usize = 6;
    const WORK: u64 = 16 * 1024;
    for read_limit in [EXACT_READS, EXACT_READS - 1] {
        let mut reads = read_limit;
        let mut work = WORK;
        let mut frontier = Slots::create(&root.join(format!("frontier-{read_limit}")), 3).unwrap();
        let mut visited = Slots::create(&root.join(format!("visited-{read_limit}")), 4).unwrap();
        seed_frontier(&roots, &mut frontier).unwrap();
        let mut load = |id, reads: &mut usize, work: &mut u64| {
            for pack in &mut retained {
                if let Some(body) = pack.read(id, reads, work)? {
                    return Ok(body);
                }
            }
            Err(RepositoryError::ReferenceMissing)
        };
        assert!(visit_next(&mut frontier, &mut visited, &mut |id| {
            load(id, &mut reads, &mut work)
        }).unwrap());
        assert_eq!(visited.len, 1);
        assert!(frontier.len > 0);
        let paused = frontier_progress_record(&frontier, &visited, reads, work);
        assert_eq!(fs::read(&selected).unwrap(), before.as_bytes());
        assert_eq!(frontier_progress_record(&frontier, &visited, reads, work), paused);

        let result = loop {
            match visit_next(&mut frontier, &mut visited, &mut |id| {
                load(id, &mut reads, &mut work)
            }) {
                Ok(true) => (),
                result => break result,
            }
        };
        assert_eq!(reads, 0);
        assert_eq!(fs::read(&selected).unwrap(), before.as_bytes());
        if read_limit == EXACT_READS {
            assert!(!result.unwrap());
            assert_eq!(frontier.len, 0);
            let actual: BTreeMap<_, _> = (0..visited.len).map(|slot| {
                let (id, kind) = visited.read(slot).unwrap();
                (id, kind.unwrap())
            }).collect();
            assert_eq!(actual, expected);
            let complete = frontier_progress_record(&frontier, &visited, reads, work);
            assert_eq!(
                paused,
                "offline-fixture-frontier-v1 pending_records=3 visited_records=1 \
                 body_reads_remaining=5 body_work_units_remaining=15954 restart=disabled",
            );
            assert_eq!(
                complete,
                "offline-fixture-frontier-v1 pending_records=0 visited_records=4 \
                 body_reads_remaining=0 body_work_units_remaining=15109 restart=disabled",
            );
            println!("{paused}\n{complete}");
        } else {
            assert!(matches!(result, Err(RepositoryError::Pack(PackError::TooLarge))));
        }
    }
}

#[test]
#[ignore = "run with an absolute nonexistent disposable frontier directory"]
fn two_packs_share_exact_decoded_byte_budget() {
    let root = PathBuf::from(std::env::var_os("MRML_GITD_FRONTIER_ROOT").unwrap());
    assert!(root.is_absolute());
    fs::create_dir(&root).unwrap();

    let active = Fixture::new();
    let active_records = [active.first.record(), active.second.record()];
    let before = check(
        &active.candidate(&active_records),
        &[active.first.bytes(), active.second.bytes()],
    ).unwrap().statement;
    let selected = root.join("selected.statement");
    fs::write(&selected, before.as_bytes()).unwrap();

    let pending = Fixture::at_generation(BlobPlacement::CommitPack, true);
    let pairs = [pending.first.bytes(), pending.second.bytes()];
    let records = [pending.first.record(), pending.second.record()];
    let candidate = pending.candidate(&records);

    // Measure each pair in isolation. The decoder charges inflated delta
    // instructions as well as reconstructed bodies, so final payload lengths
    // alone cannot supply the shared limit for these ordinary encoded packs.
    let measured = pairs.map(|pair| {
        const MEASUREMENT_LIMIT: usize = 4096;
        let mut remaining = MEASUREMENT_LIMIT;
        parse_pack_with_index_bounded(pair.pack, FORMAT, &mut remaining).unwrap();
        let charged = MEASUREMENT_LIMIT - remaining;
        assert!(charged > 0);
        charged
    });
    let exact_bytes = measured[0].checked_add(measured[1]).unwrap();
    let short_bytes = exact_bytes - 1;
    assert!(measured.into_iter().all(|charged| charged <= short_bytes));
    println!("pack_decode_debits={},{}", measured[0], measured[1]);

    let exact = check_bounded(
        &candidate, &pairs, Limits { expanded_bytes: exact_bytes, ..OFFLINE_LIMITS },
    ).unwrap();
    assert_eq!(exact.reachable, 4);
    assert_ne!(exact.statement, before);
    assert_eq!(fs::read(&selected).unwrap(), before.as_bytes());
    println!("decoded_limit={exact_bytes} reachable={}", exact.reachable);

    assert_eq!(
        check_bounded(
            &candidate, &pairs, Limits { expanded_bytes: short_bytes, ..OFFLINE_LIMITS },
        ).unwrap_err(),
        Refusal::Pack,
    );
    assert_eq!(fs::read(&selected).unwrap(), before.as_bytes());
    println!("decoded_limit={short_bytes} result=refused selected_generation=2");
}

#[test]
#[ignore = "run with an absolute nonexistent disposable frontier directory"]
fn retained_pairs_share_exact_decoded_byte_budget() {
    let root = PathBuf::from(std::env::var_os("MRML_GITD_FRONTIER_ROOT").unwrap());
    assert!(root.is_absolute());
    fs::create_dir(&root).unwrap();

    let active = Fixture::new();
    let before = candidate_statement(
        &active.candidate(&[active.first.record(), active.second.record()]),
    ).unwrap();
    let selected = root.join("selected.statement");
    fs::write(&selected, before.as_bytes()).unwrap();

    let pending = Fixture::at_generation(BlobPlacement::CommitPack, true);
    let (head, roots) = parse_snapshot_inventory(
        FORMAT, &pending.refs, std::str::from_utf8(HEAD).unwrap(),
    ).unwrap();
    assert_eq!(head.as_str(), "refs/heads/main");

    // Debits from the previously qualified resident comparator. The
    // second includes 76 bytes of delta program and 382 bytes of bodies.
    const FIRST: u64 = 34;
    const SECOND: u64 = 458;
    const EXACT: u64 = FIRST + SECOND;
    for limit in [EXACT, EXACT - 1] {
        let mut remaining = limit;
        let scratch = root.join(limit.to_string());
        fs::create_dir(&scratch).unwrap();

        let first = pending.first.bytes();
        let first_pack = write_fixture_pack(&scratch.join("first.pack"), first.pack);
        let first = RetainedFixturePack::verify_with_decode_budget(
            first_pack, first.index, &scratch.join("first.extents"), &mut remaining,
        ).unwrap();
        assert_eq!(limit - remaining, FIRST);

        let second = pending.second.bytes();
        let second_pack = write_fixture_pack(&scratch.join("second.pack"), second.pack);
        let second = RetainedFixturePack::verify_with_decode_budget(
            second_pack, second.index, &scratch.join("second.extents"), &mut remaining,
        );

        if limit == EXACT {
            let mut retained = [first, second.unwrap()];
            assert_eq!(remaining, 0);
            let mut frontier = Slots::create(&scratch.join("frontier"), 3).unwrap();
            let mut visited = Slots::create(&scratch.join("visited"), 4).unwrap();
            let mut reads = 6;
            let mut work = 16 * 1024;
            traverse(&roots, &mut frontier, &mut visited, |id| {
                for pack in &mut retained {
                    if let Some(body) = pack.read(id, &mut reads, &mut work)? {
                        return Ok(body);
                    }
                }
                Err(RepositoryError::ReferenceMissing)
            }).unwrap();
            assert_eq!(visited.len, 4);
            println!("retained_limit={limit} debits={FIRST},{SECOND} reachable={}", visited.len);
        } else {
            assert!(matches!(second, Err(PackError::TooLarge)));
            // The remaining 208 bytes cannot fund the 209-byte delta body.
            assert_eq!(remaining, 208);
            println!("retained_limit={limit} remaining={remaining} result=refused");
        }
        assert_eq!(fs::read(&selected).unwrap(), before.as_bytes());
    }
}
