//! File-backed replay for the fixed developer fixture.

use super::{BlobPlacement, Candidate, Fixture, PairBytes, candidate_statement};
use super::mirror_multipack_candidate::{Refusal, check};
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};

const TREE: &str = "tree-batch";
const HISTORY: &str = "history-batch";
const FIXTURE_FILE_LIMIT: u64 = 4096;

fn root() -> PathBuf {
    std::env::var_os("MRML_GITD_REOPEN_ROOT")
        .map(PathBuf::from)
        .filter(|path| path.is_absolute())
        .expect("provide an absolute disposable fixture directory")
}

fn manifest(candidate: &Candidate<'_>) -> String {
    format!("{TREE}\n{HISTORY}\n{}", candidate_statement(candidate).unwrap())
}

fn save(path: &Path, bytes: &[u8]) -> io::Result<()> {
    assert!((bytes.len() as u64) <= FIXTURE_FILE_LIMIT);
    OpenOptions::new().write(true).create_new(true).open(path)?.write_all(bytes)
}

fn read(path: &Path) -> io::Result<Vec<u8>> {
    if !fs::symlink_metadata(path)?.is_file() {
        return Err(io::Error::other("expected a regular fixture file"));
    }
    let mut bytes = Vec::new();
    File::open(path)?.take(FIXTURE_FILE_LIMIT + 1).read_to_end(&mut bytes)?;
    if (bytes.len() as u64) > FIXTURE_FILE_LIMIT {
        return Err(io::Error::other("fixture file exceeds its bound"));
    }
    Ok(bytes)
}

fn save_pair(root: &Path, name: &str, pair: PairBytes<'_>) -> io::Result<()> {
    save(&root.join(format!("{name}.pack")), pair.pack)?;
    save(&root.join(format!("{name}.idx")), pair.index)
}

fn reopen_pair(root: &Path, name: &str) -> io::Result<(Vec<u8>, Vec<u8>)> {
    Ok((read(&root.join(format!("{name}.pack")))?, read(&root.join(format!("{name}.idx")))?))
}

#[test]
#[ignore = "run with an explicit disposable directory and a separate reader process"]
fn save_pending_reopen_fixture() -> io::Result<()> {
    let root = root();
    fs::create_dir(&root)?;
    let active = Fixture::new();
    let active_records = [active.first.record(), active.second.record()];
    let active_selection = active.candidate(&active_records);
    let selected = check(&active_selection, &[active.first.bytes(), active.second.bytes()]).unwrap();
    save(&root.join("selected.statement"), selected.statement.as_bytes())?;
    let retained = root.join("selected");
    fs::create_dir(&retained)?;
    save(&retained.join("refs"), active_selection.refs)?;
    save(&retained.join("head"), active_selection.head)?;
    save_pair(&retained, TREE, active.first.bytes())?;
    save_pair(&retained, HISTORY, active.second.bytes())?;

    let pending = Fixture::at_generation(BlobPlacement::CommitPack, true);
    let records = [pending.first.record(), pending.second.record()];
    let candidate = pending.candidate(&records);
    let tree = pending.first.bytes();
    let history = pending.second.bytes();
    assert_eq!(check(&candidate, &[tree, history]).unwrap().reachable, 4);
    for case in ["complete", "incomplete"] {
        let directory = root.join(case);
        fs::create_dir(&directory)?;
        save(&directory.join("pending.manifest"), manifest(&candidate).as_bytes())?;
        save(&directory.join("refs"), candidate.refs)?;
        save(&directory.join("head"), candidate.head)?;
        save_pair(&directory, TREE, tree)?;
        if case == "complete" {
            save_pair(&directory, HISTORY, history)?;
        }
    }
    println!("fixture_saved pid={} selected_generation=2 pending_generation=3", std::process::id());
    Ok(())
}

#[test]
#[ignore = "reopen the explicit disposable directory in a fresh process"]
fn reopen_pending_fixture() -> io::Result<()> {
    let root = root();
    let case = std::env::var("MRML_GITD_REOPEN_CASE").expect("provide complete or incomplete");
    assert!(matches!(case.as_str(), "complete" | "incomplete"));
    let directory = root.join(&case);
    let selected_path = root.join("selected.statement");

    let active = Fixture::new();
    let active_records = [active.first.record(), active.second.record()];
    let selected = read(&selected_path)?;
    assert_eq!(selected, candidate_statement(&active.candidate(&active_records)).unwrap().as_bytes());

    let pending = Fixture::at_generation(BlobPlacement::CommitPack, true);
    let records = [pending.first.record(), pending.second.record()];
    let expected = pending.candidate(&records);
    let stored = read(&directory.join("pending.manifest"))?;
    assert_eq!(stored, manifest(&expected).as_bytes());
    let refs = read(&directory.join("refs"))?;
    let head = read(&directory.join("head"))?;
    let candidate = Candidate { refs: &refs, head: &head, ..expected };
    assert_eq!(stored, manifest(&candidate).as_bytes());

    let (tree_pack, tree_index) = reopen_pair(&directory, TREE)?;
    let tree = PairBytes { pack: &tree_pack, index: &tree_index };
    let history = match reopen_pair(&directory, HISTORY) {
        Ok(pair) => Some(pair),
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            assert!(!directory.join(format!("{HISTORY}.pack")).try_exists()?);
            assert!(!directory.join(format!("{HISTORY}.idx")).try_exists()?);
            None
        }
        Err(error) => return Err(error),
    };
    let outcome = match history.as_ref() {
        Some((pack, index)) => check(&candidate, &[tree, PairBytes { pack, index }]),
        None => check(&candidate, &[tree]),
    };
    match case.as_str() {
        "complete" => {
            assert_eq!(outcome.unwrap().reachable, 4);
            println!("fixture_reopened pid={} closure=complete reachable=4 selected_generation=2", std::process::id());
        }
        _ => {
            assert_eq!(outcome.unwrap_err(), Refusal::MissingPair);
            let retained_root = root.join("selected");
            let refs = read(&retained_root.join("refs"))?;
            let head = read(&retained_root.join("head"))?;
            let retained = Candidate { refs: &refs, head: &head, ..active.candidate(&active_records) };
            assert_eq!(retained.generation, 2);
            assert_ne!(retained.refs, candidate.refs);

            let (tree_pack, tree_index) = reopen_pair(&retained_root, TREE)?;
            let (history_pack, history_index) = reopen_pair(&retained_root, HISTORY)?;
            let retained_files = [
                PairBytes { pack: &tree_pack, index: &tree_index },
                PairBytes { pack: &history_pack, index: &history_index },
            ];
            let reopened = check(&retained, &retained_files).unwrap();
            assert_eq!(reopened.statement.as_bytes(), selected.as_slice());
            assert_eq!(reopened.reachable, 3);
            println!(
                "fixture_reopened pid={} closure=refused reason=MissingPair selected_generation={} selected_reachable={}",
                std::process::id(),
                retained.generation,
                reopened.reachable,
            );
        }
    }
    assert_eq!(read(&selected_path)?, selected);
    Ok(())
}
