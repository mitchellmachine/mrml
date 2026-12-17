//! Bounded in-memory demonstration. This executable is not an installed Gitd command.

mod mirror_multipack_candidate;

use mirror_multipack_candidate::{Candidate, ExportView, PairBytes, PairRecord, check, hex};
use mrml_crypto::Sha256;
use mrml_git_core::{
    ObjectFormat, ObjectId, ObjectKind, PackObject, build_pack_index_v2, encode_pack_with_format,
    hash_object, parse_pack_with_index_bounded,
};
use std::fs::OpenOptions;
use std::io::{self, Write};
use std::path::Path;
use std::process::ExitCode;

const FORMAT: ObjectFormat = ObjectFormat::Sha1;
const HEAD: &[u8] = b"refs/heads/main\n";

struct FixturePair {
    pack: Vec<u8>,
    index: Vec<u8>,
    objects: usize,
}

impl FixturePair {
    fn new(objects: &[PackObject]) -> Self {
        let pack = encode_pack_with_format(objects, FORMAT).expect("synthetic pack");
        let (_, entries) = parse_pack_with_index_bounded(&pack, FORMAT, &mut 4096usize)
            .expect("small synthetic pack");
        let checksum = ObjectId::from_bytes(FORMAT, &pack[pack.len() - FORMAT.hash_len()..])
            .expect("synthetic SHA-1 trailer");
        let index = build_pack_index_v2(FORMAT, &entries, checksum).expect("synthetic index");
        Self {
            pack: pack.to_vec(),
            index: index.to_vec(),
            objects: objects.len(),
        }
    }

    fn bytes(&self) -> PairBytes<'_> {
        PairBytes {
            pack: &self.pack,
            index: &self.index,
        }
    }

    fn record(&self) -> PairRecord {
        PairRecord {
            pack_sha256: Sha256::digest(&self.pack),
            index_sha256: Sha256::digest(&self.index),
            pack_bytes: self.pack.len(),
            index_bytes: self.index.len(),
            objects: self.objects,
        }
    }
}

struct Fixture {
    first: FixturePair,
    second: FixturePair,
    refs: String,
    generation: u64,
}

impl Fixture {
    fn new() -> Self {
        Self::with_blob(true)
    }

    fn with_blob(include_blob: bool) -> Self {
        Self::at_generation(include_blob, false)
    }

    fn at_generation(include_blob: bool, advanced: bool) -> Self {
        let object = |kind, contents: &[u8]| PackObject {
            id: hash_object(FORMAT, kind, contents),
            kind,
            contents: contents.iter().copied().collect(),
        };
        let blob = object(ObjectKind::Blob, b"fixture contents\n");
        let mut tree_bytes = b"100644 README\0".to_vec();
        tree_bytes.extend_from_slice(blob.id.as_bytes());
        let tree = object(ObjectKind::Tree, &tree_bytes);
        let commit = format!(
            "tree {}\nauthor Fixture <fixture@example.invalid> 1 +0000\ncommitter Fixture <fixture@example.invalid> 1 +0000\n\nfixture\n",
            tree.id.to_hex(),
        );
        let tip = object(ObjectKind::Commit, commit.as_bytes());
        let previous_tip = tip.id;
        let mut commit_pack = vec![tip];
        let main_tip = if advanced {
            let commit = format!(
                "tree {}\nparent {}\nauthor Fixture <fixture@example.invalid> 2 +0000\ncommitter Fixture <fixture@example.invalid> 2 +0000\n\nnext fixture\n",
                tree.id.to_hex(),
                previous_tip.to_hex(),
            );
            let next = object(ObjectKind::Commit, commit.as_bytes());
            let id = next.id;
            commit_pack.push(next);
            id
        } else {
            previous_tip
        };
        let refs = format!(
            "refs/heads/main {}\nrefs/heads/topic {}\n",
            main_tip.to_hex(),
            previous_tip.to_hex(),
        );
        if include_blob {
            commit_pack.push(blob);
        }
        Self {
            first: FixturePair::new(&[tree]),
            second: FixturePair::new(&commit_pack),
            refs,
            generation: if advanced { 3 } else { 2 },
        }
    }

    fn candidate<'a>(&'a self, pairs: &'a [PairRecord]) -> Candidate<'a> {
        Candidate {
            repository: "owner/synthetic",
            generation: self.generation,
            refs: self.refs.as_bytes(),
            head: HEAD,
            pairs,
        }
    }
}

fn write_export(root: &Path, view: &ExportView<'_>) -> io::Result<()> {
    std::fs::create_dir(root)?;
    std::fs::create_dir(root.join("refs"))?;
    let write_new = |relative: &str, contents: &[u8]| {
        let path = root.join(relative);
        std::fs::create_dir_all(path.parent().expect("file has parent"))?;
        OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(path)?
            .write_all(contents)
    };
    for path in view.paths() {
        let response = view
            .response(path)
            .ok_or_else(|| io::Error::other("fixture response exceeds limit"))?;
        write_new(path, response)?;
    }
    // Git's bare-repository framing is outside the response view.
    write_new(
        "config",
        b"[core]\n\trepositoryformatversion = 0\n\tbare = true\n",
    )?;
    let refs = view
        .response("info/refs")
        .ok_or_else(|| io::Error::other("missing fixture refs"))?;
    let packed: Vec<u8> = refs
        .iter()
        .map(|&byte| if byte == b'\t' { b' ' } else { byte })
        .collect();
    write_new("packed-refs", &packed)
}

fn write_stock_fixture(root: &Path) -> io::Result<()> {
    let previous = Fixture::new();
    let candidate = Fixture::at_generation(true, true);
    let previous_records = [previous.first.record(), previous.second.record()];
    let candidate_records = [candidate.first.record(), candidate.second.record()];
    let previous = check(
        &previous.candidate(&previous_records),
        &[previous.first.bytes(), previous.second.bytes()],
    )
    .map_err(|error| io::Error::other(format!("previous fixture: {error:?}")))?;
    let candidate = check(
        &candidate.candidate(&candidate_records),
        &[candidate.first.bytes(), candidate.second.bytes()],
    )
    .map_err(|error| io::Error::other(format!("candidate fixture: {error:?}")))?;
    std::fs::create_dir(root)?;
    write_export(&root.join("previous.git"), &previous.export)?;
    write_export(&root.join("candidate.git"), &candidate.export)
}

fn main() -> ExitCode {
    let args: Vec<_> = std::env::args_os().skip(1).collect();
    if let [option, root] = args.as_slice() {
        if option == "--write-stock-fixture" {
            return match write_stock_fixture(Path::new(root)) {
                Ok(()) => ExitCode::SUCCESS,
                Err(error) => {
                    eprintln!("stock fixture refused: {error}");
                    ExitCode::FAILURE
                }
            };
        }
    }
    if !args.is_empty() {
        eprintln!("usage: mirror-intake-multipack-example [--write-stock-fixture NEW_DIRECTORY]");
        return ExitCode::FAILURE;
    }

    let fixture = Fixture::new();
    let records = [fixture.first.record(), fixture.second.record()];
    let files = [fixture.first.bytes(), fixture.second.bytes()];
    match check(&fixture.candidate(&records), &files) {
        Ok(checked) => {
            println!(
                "offline-multipack-candidate-v1 result=closure-checked pairs={} encoded_bytes={} objects={} reachable={} statement_sha256={} closure=complete input=unverified backing=unverified admission=not-assessed",
                records.len(),
                checked.encoded_bytes,
                checked.objects,
                checked.reachable,
                hex(&Sha256::digest(checked.statement.as_bytes())),
            );
            ExitCode::SUCCESS
        }
        Err(reason) => {
            eprintln!("offline-multipack-candidate-v1 result=refused reason={reason:?}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use mirror_multipack_candidate::{Limits, OFFLINE_LIMITS, Refusal, check_bounded};

    #[test]
    fn binds_complete_ordered_pairs_and_exact_selection_bytes() {
        let fixture = Fixture::new();
        let records = [fixture.first.record(), fixture.second.record()];
        let files = [fixture.first.bytes(), fixture.second.bytes()];
        let candidate = fixture.candidate(&records);
        let checked = check(&candidate, &files).unwrap();
        assert_eq!(checked.objects, 3);
        assert_eq!(checked.reachable, 3);
        assert_eq!(
            checked.encoded_bytes,
            files
                .iter()
                .map(|pair| pair.pack.len() + pair.index.len())
                .sum()
        );
        let mut lines = checked.statement.lines();
        assert_eq!(
            lines.next(),
            Some("MRML offline SHA-1 multi-pack candidate v1")
        );
        assert_eq!(
            lines.next().unwrap(),
            format!(
                "repository-sha256={}",
                hex(&Sha256::digest(b"owner/synthetic"))
            )
        );
        assert_eq!(lines.next(), Some("generation=2"));
        assert_eq!(
            lines.next().unwrap(),
            format!("refs-sha256={}", hex(&Sha256::digest(candidate.refs)))
        );
        assert_eq!(
            lines.next().unwrap(),
            format!("head-sha256={}", hex(&Sha256::digest(HEAD)))
        );
        assert_eq!(lines.next(), Some("pairs=2"));
        for row in records {
            assert_eq!(
                lines.next().unwrap(),
                format!(
                    "pair={} {} {} {} {}",
                    row.pack_bytes,
                    row.index_bytes,
                    row.objects,
                    hex(&row.pack_sha256),
                    hex(&row.index_sha256)
                ),
            );
        }
        assert_eq!(lines.next(), None);
        assert!(checked.statement.ends_with('\n'));

        let reordered = [records[1], records[0]];
        let reordered_files = [files[1], files[0]];
        assert_ne!(
            check(&fixture.candidate(&reordered), &reordered_files)
                .unwrap()
                .statement,
            checked.statement
        );
        let alternate_head = Candidate {
            head: b"refs/heads/topic\n",
            ..candidate
        };
        assert_ne!(
            check(&alternate_head, &files).unwrap().statement,
            checked.statement
        );
    }

    #[test]
    fn missing_duplicate_or_incorrect_pair_never_yields_a_statement() {
        let fixture = Fixture::new();
        let records = [fixture.first.record(), fixture.second.record()];
        let files = [fixture.first.bytes(), fixture.second.bytes()];
        let candidate = fixture.candidate(&records);
        assert_eq!(
            check(&candidate, &files[..1]).unwrap_err(),
            Refusal::MissingPair
        );
        assert_eq!(
            check(&candidate, &[files[0], files[1], files[1]]).unwrap_err(),
            Refusal::ExtraPair
        );
        let mut different_digest = records;
        different_digest[1].pack_sha256 = records[0].index_sha256;
        assert_eq!(
            check(&fixture.candidate(&different_digest), &files).unwrap_err(),
            Refusal::Digest
        );
        let duplicates = [records[0], records[0]];
        assert_eq!(
            check(&fixture.candidate(&duplicates), &[files[0], files[0]]).unwrap_err(),
            Refusal::DuplicatePack
        );

        let swapped = PairBytes {
            pack: files[1].pack,
            index: files[0].index,
        };
        let mut crossed = records[1];
        crossed.index_sha256 = records[0].index_sha256;
        crossed.index_bytes = records[0].index_bytes;
        assert_eq!(
            check(
                &fixture.candidate(&[records[0], crossed]),
                &[files[0], swapped]
            )
            .unwrap_err(),
            Refusal::DuplicateIndex
        );
        assert_eq!(
            check(&candidate, &[files[0], swapped]).unwrap_err(),
            Refusal::Length
        );
        assert_eq!(
            check(&fixture.candidate(&[crossed]), &[swapped]).unwrap_err(),
            Refusal::Index
        );
    }

    #[test]
    fn every_pair_can_verify_while_a_referenced_blob_is_missing() {
        let full = Fixture::new();
        let missing = Fixture::with_blob(false);
        assert_eq!(missing.refs, full.refs);
        let files = [missing.first.bytes(), missing.second.bytes()];
        let records = [missing.first.record(), missing.second.record()];
        assert_eq!(
            check(&missing.candidate(&records), &files).unwrap_err(),
            Refusal::Closure(mrml_git::RepositoryError::ReferenceMissing)
        );
    }

    #[test]
    fn export_returns_only_exact_individual_members_and_selected_metadata() {
        let fixture = Fixture::new();
        let files = [fixture.first.bytes(), fixture.second.bytes()];
        let records = [fixture.first.record(), fixture.second.record()];
        let checked = check(&fixture.candidate(&records), &files).unwrap();
        let view = checked.export;
        let first = ObjectId::from_bytes(FORMAT, &files[0].pack[files[0].pack.len() - 20..])
            .unwrap()
            .to_hex();
        let second = ObjectId::from_bytes(FORMAT, &files[1].pack[files[1].pack.len() - 20..])
            .unwrap()
            .to_hex();
        let names = [first, second];
        let listing = format!("P pack-{}.pack\nP pack-{}.pack\n\n", names[0], names[1]);
        assert_eq!(
            view.response("objects/info/packs"),
            Some(listing.as_bytes())
        );
        assert_eq!(view.response("HEAD"), Some(&b"ref: refs/heads/main\n"[..]));
        let refs: String = fixture
            .refs
            .lines()
            .map(|row| {
                let (name, id) = row.split_once(' ').unwrap();
                format!("{id}\t{name}\n")
            })
            .collect();
        assert_eq!(view.response("info/refs"), Some(refs.as_bytes()));
        for (name, pair) in names.iter().zip(files) {
            assert_eq!(
                view.response(&format!("objects/pack/pack-{name}.pack")),
                Some(pair.pack)
            );
            assert_eq!(
                view.response(&format!("objects/pack/pack-{name}.idx")),
                Some(pair.index)
            );
        }
        assert_eq!(view.paths().count(), 7);
        assert_eq!(view.response("objects/info/alternates"), None);
        assert_eq!(view.response("config"), None);
        assert_eq!(
            view.response("objects/pack/pack-0000000000000000000000000000000000000000.pack"),
            None
        );
    }

    #[test]
    fn refuses_file_count_object_and_aggregate_limits() {
        let fixture = Fixture::new();
        let records = [fixture.first.record(), fixture.second.record()];
        let files = [fixture.first.bytes(), fixture.second.bytes()];
        let mut oversized = records[1];
        oversized.pack_bytes = 16 * 1024 * 1024 + 1;
        assert_eq!(
            check(&fixture.candidate(&[records[0], oversized]), &files).unwrap_err(),
            Refusal::FileLimit
        );
        let mut wrong_count = records[1];
        wrong_count.objects += 1;
        assert_eq!(
            check(&fixture.candidate(&[records[0], wrong_count]), &files).unwrap_err(),
            Refusal::ObjectCount
        );
        let over_count = [records[0]; OFFLINE_LIMITS.pairs + 1];
        let over_files = [files[0]; OFFLINE_LIMITS.pairs + 1];
        assert_eq!(
            check(&fixture.candidate(&over_count), &over_files).unwrap_err(),
            Refusal::PairCount
        );

        // Two small ordinary pairs fit independently. Check the shared limits
        // with exactly the actual aggregate demand, then one unit less.
        let candidate = fixture.candidate(&records);
        let exact = Limits {
            pairs: 2,
            encoded_bytes: files
                .iter()
                .map(|pair| pair.pack.len() + pair.index.len())
                .sum(),
            objects: 3,
            ..OFFLINE_LIMITS
        };
        assert!(check_bounded(&candidate, &files, exact).is_ok());
        let byte_short = Limits {
            encoded_bytes: exact.encoded_bytes - 1,
            ..exact
        };
        assert_eq!(
            check_bounded(&candidate, &files, byte_short).unwrap_err(),
            Refusal::AggregateBytes
        );
        let object_short = Limits {
            objects: 1,
            ..exact
        };
        assert_eq!(
            check_bounded(&candidate, &files, object_short).unwrap_err(),
            Refusal::AggregateObjects
        );
        let expanded_short = Limits {
            expanded_bytes: 1,
            ..exact
        };
        assert_eq!(
            check_bounded(&candidate, &files, expanded_short).unwrap_err(),
            Refusal::Pack
        );
    }
}
