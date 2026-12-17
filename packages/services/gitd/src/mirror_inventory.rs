//! Read-only comparison of supplied snapshot inventories.

use mrml_git::FullRefName;
use mrml_git_core::{ObjectFormat, ObjectId};
use mrml_gitd_edge::RepositoryIdentity;
use std::cmp::Ordering;

#[path = "mirror_head_inventory.rs"]
mod mirror_head_inventory;
pub use mirror_head_inventory::{DeclaredHead, inspect_declared_head, parse_snapshot_inventory};

/// Inventory bytes and the snapshot identity supplied with them.
#[derive(Clone, Copy)]
pub struct SnapshotInventory<'a> {
    pub repository: &'a RepositoryIdentity,
    pub format: ObjectFormat,
    pub generation: u64,
    pub refs: &'a str,
    pub head: &'a str,
}

/// The exact repository, format and generations the caller expects to compare.
#[derive(Clone, Copy)]
pub struct ExpectedSnapshotTransition<'a> {
    pub repository: &'a RepositoryIdentity,
    pub format: ObjectFormat,
    pub previous: u64,
    pub candidate: u64,
}

#[derive(Debug, PartialEq, Eq)]
pub enum SnapshotComparisonError {
    ScopeMismatch,
    GenerationMismatch,
    InvalidPreviousInventory,
    InvalidCandidateInventory,
}

#[derive(Debug, PartialEq, Eq)]
pub enum RefChange {
    Added(ObjectId),
    Moved { previous: ObjectId, candidate: ObjectId },
    Removed(ObjectId),
}

#[derive(Debug, PartialEq, Eq)]
pub struct RefDelta {
    pub name: FullRefName,
    pub change: RefChange,
}

#[derive(Debug, Default, PartialEq, Eq)]
pub struct RefCounts {
    pub added: usize,
    pub moved: usize,
    pub removed: usize,
    pub unchanged: usize,
}

impl std::fmt::Display for RefCounts {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let matched = self.moved as u128 + self.unchanged as u128;
        write!(
            f, "previous_refs={} candidate_refs={} added={} moved={} removed={} unchanged={}",
            matched + self.removed as u128, matched + self.added as u128,
            self.added, self.moved, self.removed, self.unchanged,
        )
    }
}

#[derive(Debug, PartialEq, Eq)]
pub struct SnapshotComparison {
    pub previous_head: FullRefName,
    pub candidate_head: FullRefName,
    pub counts: RefCounts,
    /// Changed refs in ascending literal name order.
    pub changes: Vec<RefDelta>,
}

/// Describes two caller-supplied inventories without authenticating them or opening a repository.
///
/// Counts and rows are bounded by the sum of the two parser-bounded inventories.
/// Ref moves mean a different exact object ID, regardless of object reachability.
pub fn compare_snapshot_inventories(
    expected: ExpectedSnapshotTransition<'_>,
    previous: SnapshotInventory<'_>,
    candidate: SnapshotInventory<'_>,
) -> std::result::Result<SnapshotComparison, SnapshotComparisonError> {
    for snapshot in [previous, candidate] {
        if snapshot.repository != expected.repository || snapshot.format != expected.format {
            return Err(SnapshotComparisonError::ScopeMismatch);
        }
    }
    if expected.previous == 0 || expected.previous >= expected.candidate
        || previous.generation != expected.previous || candidate.generation != expected.candidate
    {
        return Err(SnapshotComparisonError::GenerationMismatch);
    }

    let (previous_head, previous_refs) =
        parse_snapshot_inventory(expected.format, previous.refs, previous.head)
            .map_err(|_| SnapshotComparisonError::InvalidPreviousInventory)?;
    let (candidate_head, candidate_refs) =
        parse_snapshot_inventory(expected.format, candidate.refs, candidate.head)
            .map_err(|_| SnapshotComparisonError::InvalidCandidateInventory)?;

    let mut previous = previous_refs.into_iter().peekable();
    let mut candidate = candidate_refs.into_iter().peekable();
    let mut counts = RefCounts::default();
    let mut changes = Vec::new();
    loop {
        let order = match (previous.peek(), candidate.peek()) {
            (Some((old, _)), Some((new, _))) => old.as_str().cmp(new.as_str()),
            (Some(_), None) => Ordering::Less,
            (None, Some(_)) => Ordering::Greater,
            (None, None) => break,
        };
        let (name, change) = match order {
            Ordering::Less => {
                let (name, id) = previous.next().expect("previous ref was present");
                counts.removed += 1;
                (name, RefChange::Removed(id))
            }
            Ordering::Greater => {
                let (name, id) = candidate.next().expect("candidate ref was present");
                counts.added += 1;
                (name, RefChange::Added(id))
            }
            Ordering::Equal => {
                let (name, previous) = previous.next().expect("previous ref was present");
                let (_, candidate) = candidate.next().expect("candidate ref was present");
                if previous == candidate {
                    counts.unchanged += 1;
                    continue;
                }
                counts.moved += 1;
                (name, RefChange::Moved { previous, candidate })
            }
        };
        changes.push(RefDelta { name, change });
    }
    Ok(SnapshotComparison { previous_head, candidate_head, counts, changes })
}

#[cfg(test)]
#[path = "../tests/mirror_ref_count_inputs.rs"]
mod stock_ref_fixtures;

#[cfg(test)]
mod tests {
    use super::*;

    const MAIN: &str = "refs/heads/main\n";

    fn object(format: ObjectFormat, byte: u8) -> ObjectId {
        ObjectId::from_bytes(format, &[byte; 32][..format.hash_len()]).unwrap()
    }

    fn expected(repository: &RepositoryIdentity, format: ObjectFormat) -> ExpectedSnapshotTransition<'_> {
        ExpectedSnapshotTransition { repository, format, previous: 7, candidate: 9 }
    }

    fn inventory<'a>(
        transition: ExpectedSnapshotTransition<'a>, generation: u64, refs: &'a str, head: &'a str,
    ) -> SnapshotInventory<'a> {
        SnapshotInventory { repository: transition.repository, format: transition.format, generation, refs, head }
    }

    #[test]
    fn head_inventory_keeps_declared_states_unchecked() {
        let prefix = "mirror-head-inventory-v1 result=ok input=unverified object=unchecked";
        for format in [ObjectFormat::Sha1, ObjectFormat::Sha256] {
            let tip = object(format, 0x11).to_hex();
            let refs = format!("refs/heads/main {tip}\n");
            let detached = format!("{tip}\n");
            let cases = [
                (
                    refs.as_str(),
                    Some(MAIN),
                    format!("head_state=symbolic-declared head=refs/heads/main tip={tip}"),
                ),
                (
                    refs.as_str(),
                    Some("ref: refs/heads/next\n"),
                    "head_state=symbolic-no-ref-row head=refs/heads/next".into(),
                ),
                (refs.as_str(), Some(detached.as_str()), format!("head_state=detached tip={tip}")),
                (refs.as_str(), None, "head_state=absent".into()),
            ];
            for (refs, head, expected) in cases {
                let report = inspect_declared_head(format, refs, head).unwrap();
                assert_eq!(report.to_string(), format!("{prefix} {expected}"));
            }
            assert_eq!(
                inspect_declared_head(format, "", Some(MAIN)).unwrap().to_string(),
                format!("{prefix} head_state=symbolic-no-ref-row head=refs/heads/main"),
            );
            assert!(inspect_declared_head(format, &refs, Some("")).is_err());
            assert!(parse_snapshot_inventory(format, "", "refs/heads/next\n").is_err());
            assert!(parse_snapshot_inventory(format, &refs, &detached).is_err());
        }
    }

    #[test]
    fn reports_exact_changes_in_ref_name_order_in_both_formats() {
        let repository = RepositoryIdentity::parse("owner/fixture").unwrap();
        for format in [ObjectFormat::Sha1, ObjectFormat::Sha256] {
            let transition = expected(&repository, format);
            let next = object(format, 0x11);
            let main = object(format, 0x22);
            let old = object(format, 0x33);
            let tag = object(format, 0x44);
            let newer_tag = object(format, 0x55);
            let previous = format!("refs/heads/main {main}\nrefs/heads/old {old}\nrefs/tags/release {tag}\n");
            let candidate = format!("refs/heads/early {next}\nrefs/heads/main {main}\nrefs/tags/release {newer_tag}\n");
            let delta = compare_snapshot_inventories(
                transition,
                inventory(transition, 7, &previous, MAIN),
                inventory(transition, 9, &candidate, "refs/heads/early\n"),
            ).unwrap();
            assert_eq!(delta.previous_head.as_str(), "refs/heads/main");
            assert_eq!(delta.candidate_head.as_str(), "refs/heads/early");
            assert_eq!(delta.counts, RefCounts { added: 1, moved: 1, removed: 1, unchanged: 1 });
            assert_eq!(
                delta.changes.iter().map(|row| (row.name.as_str(), &row.change)).collect::<Vec<_>>(),
                [
                    ("refs/heads/early", &RefChange::Added(next)),
                    ("refs/heads/old", &RefChange::Removed(old)),
                    ("refs/tags/release", &RefChange::Moved { previous: tag, candidate: newer_tag }),
                ],
            );
        }
    }

    #[test]
    fn renders_ref_counts_for_stock_inventories() {
        let repository = RepositoryIdentity::parse("owner/fixture").unwrap();
        for (format, stock) in [ObjectFormat::Sha1, ObjectFormat::Sha256]
            .into_iter()
            .zip(stock_ref_fixtures::inventories())
        {
            assert_eq!(format.name(), stock.format);
            let transition = expected(&repository, format);
            let previous = inventory(transition, 7, &stock.previous, stock_ref_fixtures::PREVIOUS_HEAD);
            let changed = compare_snapshot_inventories(
                transition, previous, inventory(transition, 9, &stock.candidate, stock_ref_fixtures::CANDIDATE_HEAD),
            ).unwrap();
            assert_eq!(
                changed.counts.to_string(),
                "previous_refs=3 candidate_refs=4 added=2 moved=1 removed=1 unchanged=1",
            );
            let unchanged = compare_snapshot_inventories(
                transition, previous, inventory(transition, 9, &stock.previous, stock_ref_fixtures::PREVIOUS_HEAD),
            ).unwrap();
            assert_eq!(
                unchanged.counts.to_string(),
                "previous_refs=3 candidate_refs=3 added=0 moved=0 removed=0 unchanged=3",
            );
        }
    }


    #[test]
    fn reports_tip_advance_with_unchanged_symbolic_head() {
        let repository = RepositoryIdentity::parse("owner/fixture").unwrap();
        for (format, stock) in [ObjectFormat::Sha1, ObjectFormat::Sha256]
            .into_iter()
            .zip(stock_ref_fixtures::inventories())
        {
            assert_eq!(format.name(), stock.format);
            let previous_tip = stock.previous.lines()
                .find_map(|row| row.strip_prefix("refs/heads/main ")).unwrap();
            let candidate_tip = stock.candidate.lines()
                .find_map(|row| row.strip_prefix("refs/heads/early ")).unwrap();
            let previous = format!(
                "refs/heads/main {previous_tip}\nrefs/tags/release {previous_tip}\n"
            );
            let candidate = format!(
                "refs/heads/main {candidate_tip}\nrefs/tags/release {previous_tip}\n"
            );
            let transition = expected(&repository, format);
            let head = stock_ref_fixtures::PREVIOUS_HEAD;
            let delta = compare_snapshot_inventories(
                transition,
                inventory(transition, 7, &previous, head),
                inventory(transition, 9, &candidate, head),
            ).unwrap();

            assert_eq!(delta.previous_head.as_str(), "refs/heads/main");
            assert_eq!(delta.candidate_head, delta.previous_head);
            assert_eq!(
                delta.counts.to_string(),
                "previous_refs=2 candidate_refs=2 added=0 moved=1 removed=0 unchanged=1",
            );
            assert_eq!(
                delta.changes,
                [RefDelta {
                    name: FullRefName::parse("refs/heads/main").unwrap(),
                    change: RefChange::Moved {
                        previous: ObjectId::parse_for(format, previous_tip).unwrap(),
                        candidate: ObjectId::parse_for(format, candidate_tip).unwrap(),
                    },
                }],
            );
        }
    }

    #[test]
    fn reports_annotated_tag_object_when_peeled_tip_stays_the_same() {
        let repository = RepositoryIdentity::parse("owner/fixture").unwrap();
        for (format, commit, tag) in [
            (
                ObjectFormat::Sha1,
                "0578d56f27e4db78c55ceed28450b4ed20b0f616",
                "c37dc9eda267ad278f5505ab634fdae5bb39b0ba",
            ),
            (
                ObjectFormat::Sha256,
                "af98f84e5da66a0295a04088e3f76578014f978547c972f746606e0b1f37e945",
                "dd706b13b5d55ca9985a979c230ab55b5af6762e170c32b59cd5564a01033e04",
            ),
        ] {
            // Stock for-each-ref emits the direct tag object. Both releases peel
            // to the same commit, and the lightweight control tag stays put.
            let before = format!(
                "refs/heads/main {commit}\nrefs/tags/lightweight {commit}\nrefs/tags/release {commit}\n"
            );
            let after = format!(
                "refs/heads/main {commit}\nrefs/tags/lightweight {commit}\nrefs/tags/release {tag}\n"
            );
            let transition = expected(&repository, format);
            let delta = compare_snapshot_inventories(
                transition, inventory(transition, 7, &before, MAIN),
                inventory(transition, 9, &after, MAIN),
            ).unwrap();
            assert_eq!(delta.candidate_head, delta.previous_head);
            assert_eq!(
                delta.counts.to_string(),
                "previous_refs=3 candidate_refs=3 added=0 moved=1 removed=0 unchanged=2",
            );
            assert_eq!(
                delta.changes,
                [RefDelta {
                    name: FullRefName::parse("refs/tags/release").unwrap(),
                    change: RefChange::Moved {
                        previous: ObjectId::parse_for(format, commit).unwrap(),
                        candidate: ObjectId::parse_for(format, tag).unwrap(),
                    },
                }],
            );
        }
    }

    #[test]
    fn reports_deleted_topic_from_effective_stock_inventory() {
        let repository = RepositoryIdentity::parse("owner/fixture").unwrap();
        for (format, packed_tip, loose_tip) in [
            (
                ObjectFormat::Sha1,
                "0578d56f27e4db78c55ceed28450b4ed20b0f616",
                "78637fd40ec05727d9fcb8e96d3e5a891565b524",
            ),
            (
                ObjectFormat::Sha256,
                "af98f84e5da66a0295a04088e3f76578014f978547c972f746606e0b1f37e945",
                "ff909a249ec2277c0600685ef08bc87e30885fd8a9e3ee7cf87d43a6e736178c",
            ),
        ] {
            // Stock for-each-ref output before and after deleting a loose topic
            // with an older packed value that must disappear with it.
            let mixed = format!("refs/heads/main {packed_tip}\nrefs/heads/topic {loose_tip}\n");
            let remaining = format!("refs/heads/main {packed_tip}\n");
            let transition = expected(&repository, format);
            let previous = inventory(transition, 7, &mixed, MAIN);
            let delta = compare_snapshot_inventories(
                transition, previous, inventory(transition, 9, &remaining, MAIN),
            ).unwrap();
            assert_eq!(delta.candidate_head, delta.previous_head);
            assert_eq!(
                delta.counts.to_string(),
                "previous_refs=2 candidate_refs=1 added=0 moved=0 removed=1 unchanged=1",
            );
            assert_eq!(
                delta.changes,
                [RefDelta {
                    name: FullRefName::parse("refs/heads/topic").unwrap(),
                    change: RefChange::Removed(ObjectId::parse_for(format, loose_tip).unwrap()),
                }],
            );

            let packed_file = format!(
                "# pack-refs with: peeled fully-peeled sorted \n\
                 {packed_tip} refs/heads/main\n{packed_tip} refs/heads/topic\n",
            );
            assert_eq!(
                compare_snapshot_inventories(
                    transition, previous, inventory(transition, 9, &packed_file, MAIN),
                ),
                Err(SnapshotComparisonError::InvalidCandidateInventory),
            );
        }
    }

    #[test]
    fn reports_no_ref_changes_and_keeps_head_observable() {
        let repository = RepositoryIdentity::parse("owner/fixture").unwrap();
        let transition = expected(&repository, ObjectFormat::Sha256);
        let main = object(transition.format, 0x11);
        let refs = format!("refs/heads/main {main}\nrefs/heads/other {main}\n");
        for candidate_head in [MAIN, "refs/heads/other\n"] {
            let delta = compare_snapshot_inventories(
                transition,
                inventory(transition, 7, &refs, MAIN),
                inventory(transition, 9, &refs, candidate_head),
            ).unwrap();
            assert!(delta.changes.is_empty());
            assert_eq!(delta.counts, RefCounts { unchanged: 2, ..RefCounts::default() });
            assert_eq!(delta.previous_head.as_str(), "refs/heads/main");
            assert_eq!(delta.candidate_head.as_str(), candidate_head.trim_end_matches('\n'));
        }
    }

    #[test]
    fn reports_only_the_secondary_branch_move() {
        let repository = RepositoryIdentity::parse("owner/fixture").unwrap();
        for format in [ObjectFormat::Sha1, ObjectFormat::Sha256] {
            let transition = expected(&repository, format);
            let main = object(format, 0x11);
            let previous_topic = object(format, 0x22);
            let candidate_topic = object(format, 0x33);
            let previous = format!("refs/heads/main {main}\nrefs/heads/topic {previous_topic}\n");
            let candidate = format!("refs/heads/main {main}\nrefs/heads/topic {candidate_topic}\n");
            let delta = compare_snapshot_inventories(
                transition,
                inventory(transition, 7, &previous, MAIN),
                inventory(transition, 9, &candidate, MAIN),
            ).unwrap();

            assert_eq!(delta.previous_head.as_str(), "refs/heads/main");
            assert_eq!(delta.candidate_head, delta.previous_head);
            assert_eq!(
                delta.counts.to_string(),
                "previous_refs=2 candidate_refs=2 added=0 moved=1 removed=0 unchanged=1",
            );
            assert_eq!(
                delta.changes,
                [RefDelta {
                    name: FullRefName::parse("refs/heads/topic").unwrap(),
                    change: RefChange::Moved { previous: previous_topic, candidate: candidate_topic },
                }],
            );
        }
    }

    #[test]
    fn reports_default_branch_rename_at_the_same_tip() {
        let repository = RepositoryIdentity::parse("owner/fixture").unwrap();
        for format in [ObjectFormat::Sha1, ObjectFormat::Sha256] {
            let transition = expected(&repository, format);
            let tip = object(format, 0x11);
            let previous = format!("refs/heads/main {tip}\n");
            let candidate = format!("refs/heads/trunk {tip}\n");
            let delta = compare_snapshot_inventories(
                transition,
                inventory(transition, 7, &previous, MAIN),
                inventory(transition, 9, &candidate, "refs/heads/trunk\n"),
            ).unwrap();

            assert_eq!(delta.previous_head.as_str(), "refs/heads/main");
            assert_eq!(delta.candidate_head.as_str(), "refs/heads/trunk");
            assert_eq!(delta.counts, RefCounts { added: 1, removed: 1, ..RefCounts::default() });
            assert_eq!(
                delta.changes,
                [
                    RefDelta {
                        name: FullRefName::parse("refs/heads/main").unwrap(),
                        change: RefChange::Removed(tip),
                    },
                    RefDelta {
                        name: FullRefName::parse("refs/heads/trunk").unwrap(),
                        change: RefChange::Added(tip),
                    },
                ],
            );
        }
    }

    #[test]
    fn refuses_unexpected_repository_format_and_generations() {
        use SnapshotComparisonError::{GenerationMismatch, ScopeMismatch};
        let repository = RepositoryIdentity::parse("owner/fixture").unwrap();
        let other = RepositoryIdentity::parse("owner/other").unwrap();
        let transition = expected(&repository, ObjectFormat::Sha1);
        let main = object(transition.format, 0x11);
        let refs = format!("refs/heads/main {main}\n");
        let previous = inventory(transition, 7, &refs, MAIN);
        let candidate = inventory(transition, 9, &refs, MAIN);
        for wrong in [
            SnapshotInventory { repository: &other, ..candidate },
            SnapshotInventory { format: ObjectFormat::Sha256, ..candidate },
        ] {
            assert_eq!(compare_snapshot_inventories(transition, previous, wrong), Err(ScopeMismatch));
        }
        for wrong in [
            ExpectedSnapshotTransition { previous: 0, ..transition },
            ExpectedSnapshotTransition { candidate: 7, ..transition },
            ExpectedSnapshotTransition { previous: 8, ..transition },
            ExpectedSnapshotTransition { candidate: 10, ..transition },
        ] {
            assert_eq!(compare_snapshot_inventories(wrong, previous, candidate), Err(GenerationMismatch));
        }
        assert_eq!(compare_snapshot_inventories(transition, candidate, previous), Err(GenerationMismatch));
    }

    #[test]
    fn refuses_empty_noncanonical_or_oversized_inventories() {
        use SnapshotComparisonError::{InvalidCandidateInventory, InvalidPreviousInventory};
        let repository = RepositoryIdentity::parse("owner/fixture").unwrap();
        for (format, other_format) in [(ObjectFormat::Sha1, ObjectFormat::Sha256), (ObjectFormat::Sha256, ObjectFormat::Sha1)] {
            let transition = expected(&repository, format);
            let main = object(format, 0x11);
            let foreign = object(other_format, 0x22);
            let refs = format!("refs/heads/main {main}\n");
            let duplicate = format!("{refs}{refs}");
            let foreign = format!("refs/heads/main {foreign}\n");
            let oversized = " ".repeat(mirror_head_inventory::MAX_INVENTORY_BYTES + 1);
            let previous = inventory(transition, 7, &refs, MAIN);
            let candidate = inventory(transition, 9, &refs, MAIN);
            for invalid in ["", duplicate.as_str(), foreign.as_str(), oversized.as_str()] {
                assert_eq!(
                    compare_snapshot_inventories(transition, inventory(transition, 7, invalid, MAIN), candidate),
                    Err(InvalidPreviousInventory),
                );
            }
            assert_eq!(
                compare_snapshot_inventories(transition, previous, inventory(transition, 9, &refs, "refs/heads/missing\n")),
                Err(InvalidCandidateInventory),
            );
        }
    }
}
