//! Bounded in-memory demonstration. This executable is not an installed Gitd command.

mod mirror_multipack_candidate;
#[cfg(test)]
mod mirror_pending_reopen_fixture;
mod mirror_snapshot_signer_fixture;

use mirror_multipack_candidate::{
    AdmittedExport, Candidate, CheckedPairs, ExpectedSelection, ExportView, PairBytes, PairRecord, SnapshotProof,
    OFFLINE_LIMITS, admit, candidate_statement, hex, report_declared_bounds,
};
use mrml_crypto::Sha256;
use mrml_git_core::{
    ObjectFormat, ObjectId, ObjectKind, PackObject, build_pack_index_v2, encode_pack_with_format,
    hash_object, parse_pack_with_index_bounded,
};
use mrml_openpgp::{
    DigestAlgorithm, MAX_OPENPGP_SIGNATURE_BYTES, sign_detached_v6_ascii_with_salt,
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

enum BlobPlacement {
    #[cfg(test)]
    Missing,
    CommitPack,
    #[cfg(test)]
    BothPacks,
}

impl Fixture {
    fn new() -> Self {
        Self::at_generation(BlobPlacement::CommitPack, false)
    }

    fn at_generation(blob_placement: BlobPlacement, advanced: bool) -> Self {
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
        let tree_pack = match blob_placement {
            #[cfg(test)]
            BlobPlacement::Missing => vec![tree],
            BlobPlacement::CommitPack => {
                commit_pack.push(blob);
                vec![tree]
            }
            #[cfg(test)]
            BlobPlacement::BothPacks => {
                commit_pack.push(blob.clone());
                vec![tree, blob]
            }
        };
        Self {
            first: FixturePair::new(&tree_pack),
            second: FixturePair::new(&commit_pack),
            refs,
            generation: if advanced { 3 } else { 2 },
        }
    }

    fn candidate<'a>(&'a self, pairs: &'a [PairRecord]) -> Candidate<'a> {
        Candidate {
            repository: FIXTURE_REPOSITORY,
            generation: self.generation,
            refs: self.refs.as_bytes(),
            head: HEAD,
            pairs,
        }
    }
}

// SHA-256 of the existing recovery fixture publisher's exact armored public key.
// This pin is selected independently of the key in the submitted proof.
const FIXTURE_PUBLIC_KEY_PIN: [u8; 32] = [
    0xe2, 0x56, 0x1f, 0x07, 0x18, 0x8f, 0x84, 0x1c, 0xf1, 0x42, 0x6d, 0x20, 0xce, 0x12, 0xf4, 0xef,
    0x92, 0x11, 0x23, 0x8d, 0xe9, 0x54, 0xe7, 0x27, 0x0a, 0x43, 0x58, 0x9b, 0x50, 0x86, 0x20, 0x65,
];
const FIXTURE_REPOSITORY: &str = "owner/synthetic";

struct SignedFixture {
    statement: String,
    public_key: Vec<u8>,
    signature: Vec<u8>,
}

impl SignedFixture {
    fn sign(statement: String) -> io::Result<Self> {
        let now = mrml_runtime::unix_time_seconds()
            .and_then(|time| time.checked_sub(1))
            .ok_or_else(|| io::Error::other("fixture clock unavailable"))?;
        let mut signature = vec![0; MAX_OPENPGP_SIGNATURE_BYTES];
        let size = sign_detached_v6_ascii_with_salt(
            &mirror_snapshot_signer_fixture::synthetic_publisher(),
            statement.as_bytes(),
            DigestAlgorithm::Sha256,
            now,
            &[8; 16],
            &mut signature,
        )
        .map_err(|error| io::Error::other(format!("fixture signing: {error:?}")))?;
        signature.truncate(size);
        Ok(Self {
            statement,
            public_key: mirror_snapshot_signer_fixture::publisher_public_key(),
            signature,
        })
    }

    fn proof(&self) -> SnapshotProof<'_> {
        SnapshotProof {
            statement: self.statement.as_bytes(),
            public_key: &self.public_key,
            signature: &self.signature,
        }
    }
}

fn admit_fixture<'a>(
    fixture: &Fixture,
    expected_generation: u64,
    records: &[PairRecord],
    files: &[PairBytes<'a>],
) -> io::Result<AdmittedExport<'a>> {
    let candidate = fixture.candidate(records);
    let expected = ExpectedSelection {
        repository: FIXTURE_REPOSITORY,
        format: FORMAT,
        generation: expected_generation,
        refs: fixture.refs.as_bytes(),
        head: HEAD,
    };
    let statement = candidate_statement(&candidate)
        .map_err(|error| io::Error::other(format!("fixture statement: {error:?}")))?;
    let signed = SignedFixture::sign(statement)?;
    admit(
        &expected,
        FIXTURE_PUBLIC_KEY_PIN,
        &candidate,
        files,
        &signed.proof(),
    )
    .map_err(|error| io::Error::other(format!("fixture admission: {error:?}")))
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

fn write_stock_fixture(root: &Path, candidate: &Fixture) -> io::Result<()> {
    let previous = Fixture::new();
    let previous_records = [previous.first.record(), previous.second.record()];
    let candidate_records = [candidate.first.record(), candidate.second.record()];
    let previous = admit_fixture(
        &previous,
        2,
        &previous_records,
        &[previous.first.bytes(), previous.second.bytes()],
    )?;
    let candidate = admit_fixture(
        candidate,
        3,
        &candidate_records,
        &[candidate.first.bytes(), candidate.second.bytes()],
    )?;
    std::fs::create_dir(root)?;
    write_export(&root.join("previous.git"), previous.export())?;
    write_export(&root.join("candidate.git"), candidate.export())
}

fn declared_bounds(args: &[std::ffi::OsString]) -> Option<(String, u8)> {
    let [pack_bytes, entries] = args else {
        return None;
    };
    let positive = |value: &std::ffi::OsStr| value.to_str()?.parse::<usize>().ok().filter(|&n| n > 0);
    Some(report_declared_bounds(positive(pack_bytes)?, positive(entries)?))
}

fn declared_expansion(args: &[std::ffi::OsString]) -> Option<(String, u8)> {
    let [body_bytes] = args else {
        return None;
    };
    let text = body_bytes.to_str()?;
    let body_bytes: usize = text.parse().ok()?;
    if body_bytes.to_string() != text {
        return None;
    }
    let limit = OFFLINE_LIMITS.expanded_bytes;
    // Every final body is charged. Delta instructions contribute additional
    // bytes, so a body-byte lower bound at or below the limit cannot prove fit.
    let (result, status) = if body_bytes > limit {
        ("over-limit", 2)
    } else {
        ("indeterminate", 1)
    };
    Some((
        format!(
            "offline-multipack-expansion-v1 result={result} input=declared \
             decoded_body_bytes_lower_bound={body_bytes} expansion_limit_bytes={limit} \
             decoder_work=unknown backing=unverified admission=not-assessed"
        ),
        status,
    ))
}

fn checked_expansion_record(checked: &CheckedPairs<'_>) -> String {
    format!(
        "offline-multipack-checked-expansion-v1 result=complete input=synthetic \
         expansion_limit_bytes={} expansion_charged_bytes={} decoder_work=unknown \
         backing=unverified admission=not-assessed",
        checked.expansion_limit_bytes,
        checked.expansion_charged_bytes,
    )
}

fn main() -> ExitCode {
    let args: Vec<_> = std::env::args_os().skip(1).collect();
    if let [option, operands @ ..] = args.as_slice()
        && option == "--preflight-expansion"
    {
        let Some((record, status)) = declared_expansion(operands) else {
            eprintln!("usage: mirror-intake-multipack-example --preflight-expansion DECODED_BODY_BYTES_LOWER_BOUND");
            return ExitCode::from(64);
        };
        println!("{record}");
        return ExitCode::from(status);
    }
    if let [option, operands @ ..] = args.as_slice()
        && option == "--preflight-bounds"
    {
        let Some((record, status)) = declared_bounds(operands) else {
            eprintln!("usage: mirror-intake-multipack-example --preflight-bounds LARGEST_PACK_BYTES GENERATION_PACK_ENTRIES");
            return ExitCode::from(64);
        };
        println!("{record}");
        return ExitCode::from(status);
    }
    if let [option, root] = args.as_slice() {
        if option == "--write-stock-fixture" {
            let candidate = Fixture::at_generation(BlobPlacement::CommitPack, true);
            return match write_stock_fixture(Path::new(root), &candidate) {
                Ok(()) => ExitCode::SUCCESS,
                Err(error) => {
                    eprintln!("stock fixture refused: {error}");
                    ExitCode::FAILURE
                }
            };
        }
    }
    let report_checked_expansion =
        matches!(args.as_slice(), [option] if option == "--report-checked-expansion");
    if !args.is_empty() && !report_checked_expansion {
        eprintln!("usage: mirror-intake-multipack-example [--write-stock-fixture NEW_DIRECTORY | --preflight-bounds LARGEST_PACK_BYTES GENERATION_PACK_ENTRIES | --preflight-expansion DECODED_BODY_BYTES_LOWER_BOUND | --report-checked-expansion]");
        return ExitCode::FAILURE;
    }

    let fixture = Fixture::new();
    let records = [fixture.first.record(), fixture.second.record()];
    let files = [fixture.first.bytes(), fixture.second.bytes()];
    match admit_fixture(&fixture, 2, &records, &files) {
        Ok(admitted) => {
            let checked = admitted.report();
            if report_checked_expansion {
                println!("{}", checked_expansion_record(checked));
                return ExitCode::SUCCESS;
            }
            println!(
                "offline-multipack-candidate-v1 result=closure-checked pairs={} encoded_bytes={} objects={} reachable={} statement_sha256={} closure=complete input=fixture-signature-verified backing=unverified admission=not-assessed",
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
    use mirror_multipack_candidate::{Limits, OFFLINE_LIMITS, Refusal, check, check_bounded};

    #[test]
    fn pending_named_batches_complete_only_the_declared_closure() {
        let active = Fixture::new();
        let active_records = [active.first.record(), active.second.record()];
        let active_files = [active.first.bytes(), active.second.bytes()];
        let active_selection = active.candidate(&active_records);
        let before = check(&active_selection, &active_files).unwrap();

        let pending = Fixture::at_generation(BlobPlacement::CommitPack, true);
        let manifest = [
            ("tree-batch", pending.first.record()),
            ("history-batch", pending.second.record()),
        ];
        let records = manifest.map(|(_, record)| record);
        let candidate = pending.candidate(&records);
        let verify = |batches: &[(&str, PairBytes<'_>)]| {
            let (first, second) = match batches {
                [first, second] => (first, second),
                [] | [_] => return Err(Refusal::MissingPair),
                _ => return Err(Refusal::ExtraPair),
            };
            if [first.0, second.0] != manifest.map(|(name, _)| name) {
                return Err(Refusal::Selection);
            }
            check(&candidate, &[first.1, second.1]).map(|checked| checked.reachable)
        };

        let tree = ("tree-batch", pending.first.bytes());
        let history = ("history-batch", pending.second.bytes());
        assert_eq!(verify(&[tree]), Err(Refusal::MissingPair));
        assert_eq!(
            verify(&[tree, ("other-history", history.1)]),
            Err(Refusal::Selection)
        );
        assert_eq!(verify(&[history, tree]), Err(Refusal::Selection));
        assert_eq!(
            verify(&[tree, ("history-batch", tree.1)]),
            Err(Refusal::Length)
        );
        assert_eq!(verify(&[tree, history]), Ok(4));

        assert_eq!(active_selection.generation, 2);
        assert_eq!(candidate.generation, 3);
        assert_ne!(active_selection.refs, candidate.refs);
        let after = check(&active_selection, &active_files).unwrap();
        assert_eq!(after.statement, before.statement);
        assert_eq!(after.reachable, 3);
    }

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
        let missing = Fixture::at_generation(BlobPlacement::Missing, false);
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
        let admitted = admit_fixture(&fixture, 2, &records, &files).unwrap();
        let view = admitted.export();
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
    fn signed_scope_and_pin_are_checked_independently() {
        let fixture = Fixture::new();
        let records = [fixture.first.record(), fixture.second.record()];
        let files = [fixture.first.bytes(), fixture.second.bytes()];
        let candidate = fixture.candidate(&records);
        let mut expected = ExpectedSelection {
            repository: FIXTURE_REPOSITORY,
            format: FORMAT,
            generation: 2,
            refs: fixture.refs.as_bytes(),
            head: HEAD,
        };
        let signed = SignedFixture::sign(candidate_statement(&candidate).unwrap()).unwrap();
        let admitted = admit(
            &expected,
            FIXTURE_PUBLIC_KEY_PIN,
            &candidate,
            &files,
            &signed.proof(),
        )
        .unwrap();
        assert_eq!(admitted.report().statement, signed.statement);
        assert_eq!(
            admitted.export().response("HEAD"),
            Some(&b"ref: refs/heads/main\n"[..])
        );
        let mut wrong_pin = FIXTURE_PUBLIC_KEY_PIN;
        wrong_pin[0] ^= 1;
        assert_eq!(
            admit(&expected, wrong_pin, &candidate, &files, &signed.proof()).unwrap_err(),
            Refusal::KeyPin
        );
        expected.generation = 3;
        assert_eq!(
            admit(
                &expected,
                FIXTURE_PUBLIC_KEY_PIN,
                &candidate,
                &files,
                &signed.proof()
            )
            .unwrap_err(),
            Refusal::Selection
        );
        expected.generation = 2;
        expected.repository = "owner/other";
        assert_eq!(
            admit(
                &expected,
                FIXTURE_PUBLIC_KEY_PIN,
                &candidate,
                &files,
                &signed.proof()
            )
            .unwrap_err(),
            Refusal::Selection
        );
        expected.repository = FIXTURE_REPOSITORY;
        expected.format = ObjectFormat::Sha256;
        assert_eq!(
            admit(
                &expected,
                FIXTURE_PUBLIC_KEY_PIN,
                &candidate,
                &files,
                &signed.proof()
            )
            .unwrap_err(),
            Refusal::Selection
        );
        expected.format = FORMAT;
        expected.head = b"refs/heads/topic\n";
        assert_eq!(
            admit(
                &expected,
                FIXTURE_PUBLIC_KEY_PIN,
                &candidate,
                &files,
                &signed.proof()
            )
            .unwrap_err(),
            Refusal::Selection
        );
    }

    #[test]
    fn signed_candidate_requires_both_batches_before_exposing_closure() {
        let fixture = Fixture::new();
        let records = [fixture.first.record(), fixture.second.record()];
        let candidate = fixture.candidate(&records);
        let expected = ExpectedSelection {
            repository: FIXTURE_REPOSITORY,
            format: FORMAT,
            generation: 2,
            refs: fixture.refs.as_bytes(),
            head: HEAD,
        };
        let signed = SignedFixture::sign(candidate_statement(&candidate).unwrap()).unwrap();

        let mut received = Vec::with_capacity(records.len());
        received.push(fixture.first.bytes());
        assert_eq!(
            admit(
                &expected,
                FIXTURE_PUBLIC_KEY_PIN,
                &candidate,
                &received,
                &signed.proof()
            )
            .unwrap_err(),
            Refusal::MissingPair
        );

        received.push(fixture.second.bytes());
        let admitted = admit(
            &expected,
            FIXTURE_PUBLIC_KEY_PIN,
            &candidate,
            &received,
            &signed.proof(),
        )
        .unwrap();
        assert_eq!(admitted.report().statement, signed.statement);
        assert_eq!(admitted.report().objects, 3);
        assert_eq!(admitted.report().reachable, 3);
        assert_eq!(admitted.export().paths().count(), 7);
    }

    #[test]
    fn signed_duplicate_blob_counts_pack_entries_separately_from_reachable_objects() {
        let fixture = Fixture::at_generation(BlobPlacement::BothPacks, false);
        let records = [fixture.first.record(), fixture.second.record()];
        assert_eq!(records.map(|record| record.objects), [2, 2]);
        let files = [fixture.first.bytes(), fixture.second.bytes()];
        let candidate = fixture.candidate(&records);
        let expected = ExpectedSelection {
            repository: FIXTURE_REPOSITORY,
            format: FORMAT,
            generation: 2,
            refs: fixture.refs.as_bytes(),
            head: HEAD,
        };
        let signed = SignedFixture::sign(candidate_statement(&candidate).unwrap()).unwrap();

        assert_eq!(
            admit(
                &expected,
                FIXTURE_PUBLIC_KEY_PIN,
                &candidate,
                &files[..1],
                &signed.proof(),
            )
            .unwrap_err(),
            Refusal::MissingPair
        );

        let admitted = admit(
            &expected,
            FIXTURE_PUBLIC_KEY_PIN,
            &candidate,
            &files,
            &signed.proof(),
        )
        .unwrap();
        assert_eq!(admitted.report().statement, signed.statement);
        assert_eq!(admitted.report().objects, 4);
        assert_eq!(admitted.report().reachable, 3);
        assert_eq!(admitted.export().paths().count(), 7);
    }

    #[test]
    #[ignore = "writes a disposable export for the stock Git workflow"]
    fn write_stock_fixture_with_duplicate_blob_in_successor() {
        let root = std::path::PathBuf::from(
            std::env::var_os("MRML_GITD_STOCK_DUPLICATE_ROOT")
                .expect("set an absolute fresh fixture directory under the worktree"),
        );
        assert!(root.is_absolute() && !root.exists());

        let successor = Fixture::at_generation(BlobPlacement::BothPacks, true);
        let records = [successor.first.record(), successor.second.record()];
        assert_eq!(records.map(|record| record.objects), [2, 3]);
        let files = [successor.first.bytes(), successor.second.bytes()];
        let candidate = successor.candidate(&records);
        let exact = Limits {
            objects: 5,
            ..OFFLINE_LIMITS
        };
        let checked = check_bounded(&candidate, &files, exact).unwrap();
        assert_eq!((checked.objects, checked.reachable), (5, 4));

        // A budget of four fits each member and the reachable closure.
        // The physical duplicate still consumes a fifth entry.
        let short = Limits { objects: 4, ..exact };
        assert_eq!(
            check_bounded(&candidate, &files, short).unwrap_err(),
            Refusal::AggregateObjects,
        );
        assert!(!root.exists());

        write_stock_fixture(&root, &successor).unwrap();
    }

    #[test]
    fn signed_admission_refuses_foreign_statements_and_missing_closure() {
        let fixture = Fixture::new();
        let records = [fixture.first.record(), fixture.second.record()];
        let files = [fixture.first.bytes(), fixture.second.bytes()];
        let candidate = fixture.candidate(&records);
        let expected = ExpectedSelection {
            repository: FIXTURE_REPOSITORY,
            format: FORMAT,
            generation: 2,
            refs: fixture.refs.as_bytes(),
            head: HEAD,
        };
        let canonical = candidate_statement(&candidate).unwrap();
        let signed = SignedFixture::sign(canonical.clone()).unwrap();
        let legacy = format!(
            "MRML Gitd SHA-1 snapshot v1\nrepository={}\ngeneration=2\npack-sha256={}\nrefs-sha256={}\nhead-sha256={}\n",
            FIXTURE_REPOSITORY,
            hex(&records[0].pack_sha256),
            hex(&Sha256::digest(candidate.refs)),
            hex(&Sha256::digest(candidate.head)),
        );
        let legacy = SignedFixture::sign(legacy).unwrap();
        assert_eq!(
            admit(
                &expected,
                FIXTURE_PUBLIC_KEY_PIN,
                &candidate,
                &files,
                &legacy.proof()
            )
            .unwrap_err(),
            Refusal::Statement
        );
        let mismatched = SnapshotProof {
            statement: canonical.as_bytes(),
            ..legacy.proof()
        };
        assert_eq!(
            admit(
                &expected,
                FIXTURE_PUBLIC_KEY_PIN,
                &candidate,
                &files,
                &mismatched
            )
            .unwrap_err(),
            Refusal::Signature
        );
        let reversed = [records[1], records[0]];
        let reversed_files = [files[1], files[0]];
        assert_eq!(
            admit(
                &expected,
                FIXTURE_PUBLIC_KEY_PIN,
                &fixture.candidate(&reversed),
                &reversed_files,
                &signed.proof()
            )
            .unwrap_err(),
            Refusal::Statement,
        );

        let incomplete = Fixture::at_generation(BlobPlacement::Missing, false);
        let records = [incomplete.first.record(), incomplete.second.record()];
        let files = [incomplete.first.bytes(), incomplete.second.bytes()];
        let candidate = incomplete.candidate(&records);
        let signed = SignedFixture::sign(candidate_statement(&candidate).unwrap()).unwrap();
        assert_eq!(
            admit(
                &expected,
                FIXTURE_PUBLIC_KEY_PIN,
                &candidate,
                &files,
                &signed.proof()
            )
            .unwrap_err(),
            Refusal::Closure(mrml_git::RepositoryError::ReferenceMissing),
        );
    }

    #[test]
    fn declared_preflight_distinguishes_pack_bytes_from_generation_entries() {
        for (bytes, entries, result, pack, generation, status) in [
            ("16777216", "65536", "within-reported-limits", "within-limit", "within-limit", 0),
            ("16777217", "65536", "over-limit", "over-limit", "within-limit", 2),
            ("16777216", "65537", "over-limit", "within-limit", "over-limit", 2),
            ("16777217", "450763", "over-limit", "over-limit", "over-limit", 2),
        ] {
            let operands = [bytes.into(), entries.into()];
            assert_eq!(
                super::declared_bounds(&operands),
                Some((
                    format!(
                        "offline-multipack-preflight-v1 result={result} input=declared \
                         backing=unverified admission=not-assessed \
                         largest_pack_bytes={bytes} per_pack_byte_limit=16777216 pack_result={pack} \
                         generation_pack_entries={entries} generation_entry_limit=65536 generation_result={generation}",
                    ),
                    status,
                )),
            );
        }
    }

    #[test]
    fn checked_expansion_report_requires_complete_pairs_and_decode() {
        let fixture = Fixture::new();
        let records = [fixture.first.record(), fixture.second.record()];
        let files = [fixture.first.bytes(), fixture.second.bytes()];
        let candidate = fixture.candidate(&records);
        // The direct tree, commit, and blob bodies have 34, 156, and 17 bytes.
        let exact = Limits { expanded_bytes: 207, ..OFFLINE_LIMITS };
        let report = |files, limits| {
            check_bounded(&candidate, files, limits)
                .map(|checked| checked_expansion_record(&checked))
        };

        assert_eq!(
            report(&files, exact),
            Ok(concat!(
                "offline-multipack-checked-expansion-v1 result=complete input=synthetic ",
                "expansion_limit_bytes=207 expansion_charged_bytes=207 decoder_work=unknown ",
                "backing=unverified admission=not-assessed",
            ).to_owned()),
        );
        assert_eq!(report(&files[..1], exact), Err(Refusal::MissingPair));
        let short = Limits { expanded_bytes: 206, ..exact };
        assert_eq!(report(&files, short), Err(Refusal::Pack));
    }

    #[test]
    fn declared_expansion_distinguishes_proven_excess_from_indeterminate_fit() {
        for (bytes, result, status) in [
            ("16777216", "indeterminate", 1),
            ("17718197", "over-limit", 2),
        ] {
            assert_eq!(
                super::declared_expansion(&[bytes.into()]),
                Some((
                    format!(
                        "offline-multipack-expansion-v1 result={result} input=declared \
                         decoded_body_bytes_lower_bound={bytes} expansion_limit_bytes=16777216 \
                         decoder_work=unknown backing=unverified admission=not-assessed"
                    ),
                    status,
                )),
            );
        }
        assert!(super::declared_expansion(&["017718197".into()]).is_none());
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
            objects: exact.objects - 1,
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
