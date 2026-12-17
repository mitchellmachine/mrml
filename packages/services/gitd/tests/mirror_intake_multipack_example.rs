//! Bounded in-memory demonstration. This executable is not an installed Gitd command.

mod mirror_multipack_candidate;

use mirror_multipack_candidate::{Candidate, PairBytes, PairRecord, check, hex};
use mrml_crypto::Sha256;
use mrml_git_core::{
    ObjectFormat, ObjectId, ObjectKind, PackObject, build_pack_index_v2, encode_pack_with_format,
    hash_object, parse_pack_with_index_bounded,
};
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
}

impl Fixture {
    fn new() -> Self {
        Self::with_blob(true)
    }

    fn with_blob(include_blob: bool) -> Self {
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
        let refs = format!("refs/heads/main {}\nrefs/heads/topic {}\n", tip.id.to_hex(), tip.id.to_hex());
        let mut commit_pack = vec![tip];
        if include_blob {
            commit_pack.push(blob);
        }
        Self {
            first: FixturePair::new(&[tree]),
            second: FixturePair::new(&commit_pack),
            refs,
        }
    }

    fn candidate<'a>(&'a self, pairs: &'a [PairRecord]) -> Candidate<'a> {
        Candidate {
            repository: "owner/synthetic",
            generation: 2,
            refs: self.refs.as_bytes(),
            head: HEAD,
            pairs,
        }
    }
}

fn main() -> ExitCode {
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
