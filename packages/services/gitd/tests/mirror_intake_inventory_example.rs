//! Read-only sizing for two owned, in-memory synthetic snapshots.

use mrml_crypto::Sha256;
use mrml_git_core::{
    ObjectFormat, ObjectId, ObjectKind, PackError, PackIndexError, PackObject,
    build_pack_index_v2, encode_pack_with_format, hash_object, parse_pack_with_index_bounded,
};
use mrml_gitd::{
    ExpectedSnapshotTransition, SnapshotComparison, SnapshotComparisonError, SnapshotInventory,
    compare_snapshot_inventories, parse_snapshot_inventory, snapshot_statement_for_digest,
};
use mrml_gitd_edge::RepositoryIdentity;
use mrml_gitd_offline_preflight::{Assessment, Bound, Declared, Outcome, assess};
use std::{fmt, io::Read, process::ExitCode};

// Deliberately small ceilings for the in-memory developer path.
const PACK_BYTES: usize = 64 * 1024;
const EXPANDED_BYTES: usize = 128 * 1024;
const OBJECTS: u32 = 32;
const REF_BYTES: usize = 4096;
const HEAD: &str = "refs/heads/main\n";

#[derive(Debug)]
enum Refusal {
    PackBytes,
    RefBytes,
    ObjectCount,
    Inventory(SnapshotComparisonError),
    Pack(PackError),
    Index(PackIndexError),
    MissingCommitTip,
    LogicalEstimate,
}

impl fmt::Display for Refusal {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::PackBytes => out.write_str("fixture pack exceeds its byte cap"),
            Self::RefBytes => out.write_str("fixture ref inventory exceeds its byte cap"),
            Self::ObjectCount => out.write_str("fixture pack exceeds its object cap"),
            Self::Inventory(error) => write!(out, "snapshot inventory refused: {error:?}"),
            Self::Pack(error) => write!(out, "fixture pack refused: {error:?}"),
            Self::Index(error) => write!(out, "fixture index refused: {error:?}"),
            Self::MissingCommitTip => out.write_str("candidate ref has no commit in the supplied pack"),
            Self::LogicalEstimate => out.write_str("measured values could not produce a logical estimate"),
        }
    }
}

struct MeasuredPlan {
    transition: SnapshotComparison,
    declared: Declared,
    capacity: Assessment,
    index_bytes: usize,
    statement_digest: [u8; 32],
    expansion_limit_bytes: usize,
    expansion_remaining_bytes: usize,
}

impl MeasuredPlan {
    fn expansion_charged_bytes(&self) -> usize {
        self.expansion_limit_bytes - self.expansion_remaining_bytes
    }
}

fn measure(
    expected: ExpectedSnapshotTransition<'_>,
    active: SnapshotInventory<'_>,
    candidate: SnapshotInventory<'_>,
    pack: &[u8],
    expanded_limit: usize,
) -> Result<MeasuredPlan, Refusal> {
    if pack.len() > PACK_BYTES {
        return Err(Refusal::PackBytes);
    }
    if active.refs.len() > REF_BYTES || candidate.refs.len() > REF_BYTES {
        return Err(Refusal::RefBytes);
    }
    let transition = compare_snapshot_inventories(expected, active, candidate).map_err(Refusal::Inventory)?;
    // Bound the decoder's object table before invoking the existing pack parser.
    let count = pack.get(8..12).ok_or(Refusal::Pack(PackError::Truncated))?;
    if u32::from_be_bytes(count.try_into().expect("four-byte object count")) > OBJECTS {
        return Err(Refusal::ObjectCount);
    }
    let expansion_limit_bytes = expanded_limit.min(EXPANDED_BYTES);
    let mut remaining = expansion_limit_bytes;
    let (objects, spans) = parse_pack_with_index_bounded(pack, candidate.format, &mut remaining)
        .map_err(Refusal::Pack)?;
    let (_, refs) = parse_snapshot_inventory(candidate.format, candidate.refs, candidate.head)
        .map_err(|_| Refusal::Inventory(SnapshotComparisonError::InvalidCandidateInventory))?;
    for (_, tip) in refs {
        if !objects.iter().any(|entry| entry.id == tip && entry.kind == ObjectKind::Commit) {
            return Err(Refusal::MissingCommitTip);
        }
    }
    // The pack decoder has checked the trailer digest at this point.
    let trailer = &pack[pack.len() - candidate.format.hash_len()..];
    let checksum = ObjectId::from_bytes(candidate.format, trailer)
        .ok_or(Refusal::Index(PackIndexError::InvalidObjectId))?;
    let index = build_pack_index_v2(candidate.format, &spans, checksum).map_err(Refusal::Index)?;
    let declared = Declared {
        format: candidate.format,
        pack: pack.len() as u64,
        decoded: objects.iter().map(|object| object.contents.len() as u64).sum(),
        objects: objects.len() as u64,
        largest: objects.iter().map(|object| object.contents.len() as u64).max().unwrap_or(0),
        decoder: Bound::Unknown,
        index: match candidate.format {
            ObjectFormat::Sha1 => Bound::Unknown,
            ObjectFormat::Sha256 => Bound::Unused,
        },
        scratch_capacity: None,
    };
    let capacity = assess(&declared).ok_or(Refusal::LogicalEstimate)?;
    let statement = snapshot_statement_for_digest(
        candidate.repository.as_str(), candidate.format, candidate.generation,
        Sha256::digest(pack), candidate.refs, candidate.head,
    );
    Ok(MeasuredPlan {
        transition,
        declared,
        capacity,
        index_bytes: index.len(),
        statement_digest: Sha256::digest(statement.as_bytes()),
        expansion_limit_bytes,
        expansion_remaining_bytes: remaining,
    })
}

struct Fixture {
    repository: RepositoryIdentity,
    format: ObjectFormat,
    previous_refs: String,
    candidate_refs: String,
    pack: Vec<u8>,
}

impl Fixture {
    fn new(format: ObjectFormat) -> Result<Self, PackError> {
        let object = |kind, bytes: &[u8]| PackObject {
            id: hash_object(format, kind, bytes),
            kind,
            contents: bytes.iter().copied().collect(),
        };
        let tree = object(ObjectKind::Tree, b"");
        let commit = |parent: &str, message: &str| {
            let bytes = format!(
                "tree {}\n{parent}author Fixture <fixture@example.invalid> 1 +0000\n\
                 committer Fixture <fixture@example.invalid> 1 +0000\n\n{message}\n",
                tree.id.to_hex(),
            );
            object(ObjectKind::Commit, bytes.as_bytes())
        };
        let previous = commit("", "previous");
        let candidate = commit(&format!("parent {}\n", previous.id.to_hex()), "candidate");
        let previous_refs = format!("{} {}\n", HEAD.trim_end(), previous.id.to_hex());
        let candidate_refs = format!("{} {}\n", HEAD.trim_end(), candidate.id.to_hex());
        let pack = encode_pack_with_format(&[tree, previous, candidate], format)?;
        Ok(Self {
            repository: RepositoryIdentity::parse("fixture/owned").expect("fixed repository label"),
            format,
            previous_refs,
            candidate_refs,
            pack: pack.iter().copied().collect(),
        })
    }

    fn snapshots(&self) -> (ExpectedSnapshotTransition<'_>, SnapshotInventory<'_>, SnapshotInventory<'_>) {
        let transition = ExpectedSnapshotTransition {
            repository: &self.repository, format: self.format, previous: 2, candidate: 5,
        };
        let active = SnapshotInventory {
            repository: &self.repository, format: self.format, generation: 2,
            refs: &self.previous_refs, head: HEAD,
        };
        let candidate = SnapshotInventory { generation: 5, refs: &self.candidate_refs, ..active };
        (transition, active, candidate)
    }
}

fn inventory_record(format: ObjectFormat, expanded_limit: usize) -> Result<String, Refusal> {
    let fixture = Fixture::new(format).expect("fixed synthetic history encodes");
    let (expected, active, candidate) = fixture.snapshots();
    let plan = measure(expected, active, candidate, &fixture.pack, expanded_limit)?;
    let result = match plan.capacity.outcome {
        Outcome::Fit(_) => "within-logical-limits",
        Outcome::Over(..) => "over-limit",
        Outcome::Indeterminate => "indeterminate",
    };
    let digest = ObjectId::Sha256(plan.statement_digest).to_hex();
    Ok(format!(
        "mirror-intake-inventory-example-v1 input=synthetic backing=unverified admission=not-assessed \
         format={} expected_active={} proposed={} {} pack_bytes={} decoded_bytes={} objects={} \
         largest_object={} canonical_index_bytes={} refs_bytes={} head_bytes={} scratch_bytes={} \
         scratch_slots={} decoder_work={} publisher_index_work={} capacity_result={result} statement_sha256={digest} \
         fixture_expansion_limit_bytes={} fixture_expansion_charged_bytes={} \
         fixture_expansion_remaining_bytes={}",
        format.name(), expected.previous, expected.candidate, plan.transition.counts, plan.declared.pack,
        plan.declared.decoded, plan.declared.objects, plan.declared.largest, plan.index_bytes,
        candidate.refs.len(), candidate.head.len(), plan.capacity.scratch_bytes, plan.declared.objects,
        plan.declared.decoder, plan.declared.index, plan.expansion_limit_bytes,
        plan.expansion_charged_bytes(), plan.expansion_remaining_bytes,
    ))
}

fn bounded_record(format: ObjectFormat, limit: usize) -> Result<(String, u8), Refusal> {
    match inventory_record(format, limit) {
        Ok(record) => Ok((record, 0)),
        Err(Refusal::Pack(PackError::TooLarge)) => Ok((
            format!(
                "mirror-intake-inventory-refusal-v1 input=synthetic backing=unverified admission=not-assessed \
                 format={} fixture_expansion_limit_bytes={limit} reason=pack-too-large decoder_work=unknown",
                format.name(),
            ),
            2,
        )),
        Err(error) => Err(error),
    }
}

fn verify_receipt(format: ObjectFormat, limit: usize) -> ExitCode {
    const MAX_RECEIPT_BYTES: u64 = 1024;
    let mut bytes = Vec::new();
    if std::io::stdin().lock().take(MAX_RECEIPT_BYTES + 1).read_to_end(&mut bytes).is_err() {
        eprintln!("could not read fixture receipt");
        return ExitCode::FAILURE;
    }
    if bytes.len() as u64 > MAX_RECEIPT_BYTES {
        eprintln!("fixture receipt exceeds 1024 bytes");
        return ExitCode::from(64);
    }
    let (expected, fixture_status) = match bounded_record(format, limit) {
        Ok(record) => record,
        Err(error) => {
            eprintln!("{error}");
            return ExitCode::FAILURE;
        }
    };
    if bytes.strip_suffix(b"\n") != Some(expected.as_bytes()) {
        eprintln!("fixture receipt does not match the selected format and ceiling");
        return ExitCode::FAILURE;
    }
    println!(
        "mirror-intake-inventory-receipt-v1 input=synthetic backing=unverified admission=not-assessed \
         format={} fixture_expansion_limit_bytes={limit} result=match fixture_exit={fixture_status} \
         decoder_work=unknown",
        format.name(),
    );
    ExitCode::SUCCESS
}

fn main() -> ExitCode {
    let args: Vec<_> = std::env::args_os().skip(1).take(4).collect();
    if args.is_empty() {
        for format in [ObjectFormat::Sha1, ObjectFormat::Sha256] {
            match inventory_record(format, EXPANDED_BYTES) {
                Ok(record) => println!("{record}"),
                Err(error) => {
                    eprintln!("{error}");
                    return ExitCode::FAILURE;
                }
            }
        }
        return ExitCode::SUCCESS;
    }

    if let [option, format, limit] = args.as_slice()
        && (option == "--expansion-limit" || option == "--verify-receipt")
        && let Some(format) = match format.to_str() {
            Some("sha1") => Some(ObjectFormat::Sha1),
            Some("sha256") => Some(ObjectFormat::Sha256),
            _ => None,
        }
        && let Some(limit) = limit.to_str().and_then(|text| {
            let bytes: usize = text.parse().ok()?;
            (bytes <= EXPANDED_BYTES && bytes.to_string() == text).then_some(bytes)
        })
    {
        if option == "--verify-receipt" {
            return verify_receipt(format, limit);
        }
        return match bounded_record(format, limit) {
            Ok((record, status)) => {
                println!("{record}");
                ExitCode::from(status)
            }
            Err(error) => {
                eprintln!("{error}");
                ExitCode::FAILURE
            }
        };
    }

    eprintln!("usage: mirror-intake-inventory-example [--expansion-limit|--verify-receipt sha1|sha256 BYTES]");
    ExitCode::from(64)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn measures_candidate_bytes_and_ref_transition_in_both_formats() {
        for format in [ObjectFormat::Sha1, ObjectFormat::Sha256] {
            let fixture = Fixture::new(format).unwrap();
            let (expected, active, candidate) = fixture.snapshots();
            let plan = measure(expected, active, candidate, &fixture.pack, EXPANDED_BYTES).unwrap();
            assert_eq!(plan.declared.pack, fixture.pack.len() as u64);
            assert_eq!(plan.declared.objects, 3);
            assert_eq!(plan.index_bytes, 1032 + 3 * (format.hash_len() + 8) + 2 * format.hash_len());
            assert_eq!(plan.capacity.scratch_bytes, plan.declared.decoded + 3);
            assert_eq!(plan.transition.counts.moved, 1);
            assert_eq!(plan.transition.previous_head, plan.transition.candidate_head);
            assert!(matches!(plan.capacity.outcome, Outcome::Indeterminate));
            let later = SnapshotInventory { generation: 6, ..candidate };
            let later_expected = ExpectedSnapshotTransition { candidate: 6, ..expected };
            let later_plan = measure(later_expected, active, later, &fixture.pack, EXPANDED_BYTES).unwrap();
            assert_ne!(plan.statement_digest, later_plan.statement_digest);
        }
    }

    #[test]
    fn refuses_unmatched_generation_and_valid_pack_over_expansion_budget() {
        let fixture = Fixture::new(ObjectFormat::Sha256).unwrap();
        let (expected, active, candidate) = fixture.snapshots();
        let wrong_generation = SnapshotInventory { generation: 6, ..candidate };
        assert!(matches!(
            measure(expected, active, wrong_generation, &fixture.pack, EXPANDED_BYTES),
            Err(Refusal::Inventory(SnapshotComparisonError::GenerationMismatch))
        ));
        assert!(matches!(
            measure(expected, active, candidate, &fixture.pack, 1),
            Err(Refusal::Pack(PackError::TooLarge))
        ));
    }

    #[test]
    fn expansion_charge_matches_exact_fit_in_both_formats() {
        for format in [ObjectFormat::Sha1, ObjectFormat::Sha256] {
            let fixture = Fixture::new(format).unwrap();
            let (expected, active, candidate) = fixture.snapshots();
            let ample = measure(expected, active, candidate, &fixture.pack, EXPANDED_BYTES).unwrap();
            let charged = ample.expansion_charged_bytes();
            // The delta program is counted as well as the decoded payload.
            assert!(charged as u64 > ample.declared.decoded);
            let exact = measure(expected, active, candidate, &fixture.pack, charged).unwrap();
            assert_eq!(exact.expansion_limit_bytes, charged);
            assert_eq!(exact.expansion_remaining_bytes, 0);
            assert_eq!(exact.expansion_charged_bytes(), charged);
            assert_eq!(exact.declared.decoder, Bound::Unknown);
            assert!(matches!(
                measure(expected, active, candidate, &fixture.pack, charged - 1),
                Err(Refusal::Pack(PackError::TooLarge))
            ));
        }
    }
}
