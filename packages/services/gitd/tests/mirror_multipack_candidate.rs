//! Private offline check of a complete ordered SHA-1 pack/index declaration.

#[path = "../src/mirror_intake_limits.rs"]
mod intake_limits;

#[path = "../src/mirror_ref_inventory.rs"]
mod mirror_ref_inventory;

#[path = "../src/snapshot_signature.rs"]
mod snapshot_signature;

#[cfg(test)]
#[path = "mirror_file_frontier_fixture.rs"]
mod mirror_file_frontier_fixture;

use mirror_ref_inventory::parse_snapshot_inventory;
use mrml_crypto::Sha256;
use mrml_git::{Repository, RepositoryError, RepositoryIdentity};
use mrml_git_core::{ObjectFormat, ObjectId, build_pack_index_v2, parse_pack_with_index_bounded};
use mrml_openpgp::{MAX_OPENPGP_PUBLIC_KEY_BYTES, MAX_OPENPGP_SIGNATURE_BYTES};
use snapshot_signature::verify_snapshot_statement;
use std::borrow::Cow;
use std::collections::btree_map::{BTreeMap, Entry};
use std::fmt::Write as _;

const FORMAT: ObjectFormat = ObjectFormat::Sha1;
const FILE_LIMIT: usize = intake_limits::MAX_PACK_BYTES as usize;
const RESPONSE_LIMIT: usize = 16 * 1024 * 1024;
const MAX_REPOSITORY_BYTES: usize = 256;
const MAX_REFS_BYTES: usize = 1024 * 1024;
const MAX_HEAD_BYTES: usize = 1024;
const GRAPH_READ_BYTES: usize = 64 * 1024 * 1024;

#[derive(Clone, Copy)]
pub(super) struct PairRecord {
    pub(super) pack_sha256: [u8; 32],
    pub(super) index_sha256: [u8; 32],
    pub(super) pack_bytes: usize,
    pub(super) index_bytes: usize,
    pub(super) objects: usize,
}

#[derive(Clone, Copy)]
pub(super) struct PairBytes<'a> {
    pub(super) pack: &'a [u8],
    pub(super) index: &'a [u8],
}

pub(super) struct Candidate<'a> {
    pub(super) repository: &'a str,
    pub(super) generation: u64,
    pub(super) refs: &'a [u8],
    pub(super) head: &'a [u8],
    pub(super) pairs: &'a [PairRecord],
}

#[derive(Clone, Copy)]
pub(super) struct Limits {
    pub(super) pairs: usize,
    pub(super) encoded_bytes: usize,
    pub(super) objects: usize,
    pub(super) expanded_bytes: usize,
}

// Developer bounds for one offline check. The serving and publisher limits
// remain independent. A shared decode budget covers all pairs in this check.
pub(super) const OFFLINE_LIMITS: Limits = Limits {
    pairs: 32,
    encoded_bytes: 64 * 1024 * 1024,
    objects: 65_536,
    expanded_bytes: intake_limits::SHA1_STATIC_INDEX_EXPANDED_BYTES,
};

#[derive(Debug, PartialEq, Eq)]
pub(super) enum Refusal {
    Selection,
    PairCount,
    MissingPair,
    ExtraPair,
    FileLimit,
    AggregateBytes,
    AggregateObjects,
    DuplicatePack,
    DuplicateIndex,
    Length,
    ObjectCount,
    Digest,
    Pack,
    Index,
    ConflictingObject,
    Closure(RepositoryError),
    Statement,
    KeyPin,
    Signature,
}

/// An offline view over exactly the verified member bytes and derived Git metadata.
/// Request strings are matched literally and never opened as paths.
#[derive(Debug)]
pub(super) struct ExportView<'a> {
    files: BTreeMap<String, Cow<'a, [u8]>>,
}

impl ExportView<'_> {
    pub(super) fn paths(&self) -> impl Iterator<Item = &str> {
        self.files.keys().map(String::as_str)
    }

    pub(super) fn response(&self, path: &str) -> Option<&[u8]> {
        let bytes = self.files.get(path)?;
        (bytes.len() <= RESPONSE_LIMIT).then_some(bytes.as_ref())
    }
}

#[derive(Debug)]
pub(super) struct CheckedPairs<'a> {
    export: ExportView<'a>,
    pub(super) statement: String,
    pub(super) encoded_bytes: usize,
    pub(super) objects: usize,
    pub(super) reachable: usize,
    pub(super) expansion_limit_bytes: usize,
    pub(super) expansion_charged_bytes: usize,
    #[cfg(test)]
    reachable_ids: std::collections::BTreeSet<ObjectId>,
    #[cfg(test)]
    decoded: BTreeMap<ObjectId, mrml_git_core::PackObject>,
}

/// The caller supplies this selection independently of the submitted statement.
pub(super) struct ExpectedSelection<'a> {
    pub(super) repository: &'a str,
    pub(super) format: ObjectFormat,
    pub(super) generation: u64,
    pub(super) refs: &'a [u8],
    pub(super) head: &'a [u8],
}

pub(super) struct SnapshotProof<'a> {
    pub(super) statement: &'a [u8],
    pub(super) public_key: &'a [u8],
    pub(super) signature: &'a [u8],
}

#[derive(Debug)]
pub(super) struct AdmittedExport<'a>(CheckedPairs<'a>);

impl<'a> AdmittedExport<'a> {
    pub(super) fn report(&self) -> &CheckedPairs<'a> {
        &self.0
    }

    pub(super) fn export(&self) -> &ExportView<'a> {
        &self.0.export
    }
}

/// Admit an offline view only against the exact approved selection and pin.
/// The signature covers the multi-pack domain and never a legacy statement.
pub(super) fn admit<'a>(
    expected: &ExpectedSelection<'_>,
    pinned_key_sha256: [u8; 32],
    candidate: &Candidate<'_>,
    files: &[PairBytes<'a>],
    proof: &SnapshotProof<'_>,
) -> Result<AdmittedExport<'a>, Refusal> {
    if expected.format != FORMAT
        || expected.repository != candidate.repository
        || expected.generation != candidate.generation
        || expected.refs != candidate.refs
        || expected.head != candidate.head
        || RepositoryIdentity::parse(candidate.repository).is_err()
    {
        return Err(Refusal::Selection);
    }
    let statement = candidate_statement(candidate)?;
    if proof.statement != statement.as_bytes() {
        return Err(Refusal::Statement);
    }
    if proof.public_key.len() > MAX_OPENPGP_PUBLIC_KEY_BYTES
        || Sha256::digest(proof.public_key) != pinned_key_sha256
    {
        return Err(Refusal::KeyPin);
    }
    if proof.signature.len() > MAX_OPENPGP_SIGNATURE_BYTES {
        return Err(Refusal::Signature);
    }
    verify_snapshot_statement(proof.statement, proof.public_key, proof.signature)
        .map_err(|_| Refusal::Signature)?;
    check_declared(candidate, files, OFFLINE_LIMITS).map(AdmittedExport)
}

/// Return a statement only after every supplied pair matches its declaration
/// and all selected objects resolve within those decoded packs. Refs and HEAD
/// are bound byte-for-byte. The result provides no authentication or admission.
#[cfg(test)]
pub(super) fn check<'a>(
    candidate: &Candidate<'_>,
    files: &[PairBytes<'a>],
) -> Result<CheckedPairs<'a>, Refusal> {
    check_bounded(candidate, files, OFFLINE_LIMITS)
}

#[cfg(test)]
pub(super) fn check_bounded<'a>(
    candidate: &Candidate<'_>,
    files: &[PairBytes<'a>],
    limits: Limits,
) -> Result<CheckedPairs<'a>, Refusal> {
    check_declared(candidate, files, limits)
}

fn validate_declaration(candidate: &Candidate<'_>, limits: Limits) -> Result<(), Refusal> {
    if candidate.generation == 0
        || candidate.repository.is_empty()
        || candidate.repository.len() > MAX_REPOSITORY_BYTES
        || candidate.refs.is_empty()
        || candidate.refs.len() > MAX_REFS_BYTES
        || candidate.head.is_empty()
        || candidate.head.len() > MAX_HEAD_BYTES
    {
        return Err(Refusal::Selection);
    }
    if candidate.pairs.is_empty() || candidate.pairs.len() > limits.pairs {
        return Err(Refusal::PairCount);
    }
    Ok(())
}

pub(super) fn candidate_statement(candidate: &Candidate<'_>) -> Result<String, Refusal> {
    validate_declaration(candidate, OFFLINE_LIMITS)?;
    Ok(canonical_statement(candidate))
}

fn add_pack_entries(total: usize, entries: usize, limit: usize) -> Result<usize, Refusal> {
    total
        .checked_add(entries)
        .filter(|&sum| sum <= limit)
        .ok_or(Refusal::AggregateObjects)
}

fn exceeds_file_limit(bytes: usize) -> bool {
    bytes > FILE_LIMIT
}

pub(super) fn report_declared_bounds(pack_bytes: usize, generation_entries: usize) -> (String, u8) {
    let pack_over = exceeds_file_limit(pack_bytes);
    let generation_over = add_pack_entries(0, generation_entries, OFFLINE_LIMITS.objects).is_err();
    let (result, status) = if pack_over || generation_over {
        ("over-limit", 2)
    } else {
        ("within-reported-limits", 0)
    };
    let bound_result = |over| if over { "over-limit" } else { "within-limit" };
    (
        format!(
            "offline-multipack-preflight-v1 result={result} input=declared \
             backing=unverified admission=not-assessed \
             largest_pack_bytes={pack_bytes} per_pack_byte_limit={FILE_LIMIT} pack_result={} \
             generation_pack_entries={generation_entries} generation_entry_limit={} generation_result={}",
            bound_result(pack_over),
            OFFLINE_LIMITS.objects,
            bound_result(generation_over),
        ),
        status,
    )
}

fn check_declared<'a>(
    candidate: &Candidate<'_>,
    files: &[PairBytes<'a>],
    limits: Limits,
) -> Result<CheckedPairs<'a>, Refusal> {
    validate_declaration(candidate, limits)?;
    if files.len() > limits.pairs {
        return Err(Refusal::PairCount);
    }
    if files.len() < candidate.pairs.len() {
        return Err(Refusal::MissingPair);
    }
    if files.len() > candidate.pairs.len() {
        return Err(Refusal::ExtraPair);
    }

    let mut encoded_bytes = 0usize;
    let mut objects = 0usize;
    for (position, (record, bytes)) in candidate.pairs.iter().zip(files).enumerate() {
        if [
            record.pack_bytes,
            record.index_bytes,
            bytes.pack.len(),
            bytes.index.len(),
        ]
        .into_iter()
        .any(exceeds_file_limit)
        {
            return Err(Refusal::FileLimit);
        }
        if record.pack_bytes != bytes.pack.len() || record.index_bytes != bytes.index.len() {
            return Err(Refusal::Length);
        }
        encoded_bytes = encoded_bytes
            .checked_add(record.pack_bytes)
            .and_then(|sum| sum.checked_add(record.index_bytes))
            .filter(|&sum| sum <= limits.encoded_bytes)
            .ok_or(Refusal::AggregateBytes)?;
        let pack_count = bytes.pack.get(8..12).ok_or(Refusal::Pack)?;
        let pack_count = u32::from_be_bytes(pack_count.try_into().expect("four-byte count"));
        if record.objects == 0 || usize::try_from(pack_count).ok() != Some(record.objects) {
            return Err(Refusal::ObjectCount);
        }
        objects = add_pack_entries(objects, record.objects, limits.objects)?;
        let previous = &candidate.pairs[..position];
        if previous
            .iter()
            .any(|pair| pair.pack_sha256 == record.pack_sha256)
        {
            return Err(Refusal::DuplicatePack);
        }
        if previous
            .iter()
            .any(|pair| pair.index_sha256 == record.index_sha256)
        {
            return Err(Refusal::DuplicateIndex);
        }
    }

    let mut expanded_remaining = limits.expanded_bytes;
    let mut loaded = BTreeMap::new();
    let mut export_files = BTreeMap::new();
    let mut pack_listing = String::new();
    for (record, bytes) in candidate.pairs.iter().zip(files) {
        if Sha256::digest(bytes.pack) != record.pack_sha256
            || Sha256::digest(bytes.index) != record.index_sha256
        {
            return Err(Refusal::Digest);
        }
        let (decoded, entries) =
            parse_pack_with_index_bounded(bytes.pack, FORMAT, &mut expanded_remaining)
                .map_err(|_| Refusal::Pack)?;
        // The pack parser has checked the SHA-1 trailer and reconstructed every entry.
        let checksum =
            ObjectId::from_bytes(FORMAT, &bytes.pack[bytes.pack.len() - FORMAT.hash_len()..])
                .ok_or(Refusal::Pack)?;
        let index = build_pack_index_v2(FORMAT, &entries, checksum).map_err(|_| Refusal::Index)?;
        if &index[..] != bytes.index {
            return Err(Refusal::Index);
        }
        let name = format!("pack-{}", checksum.to_hex());
        let pack_path = format!("objects/pack/{name}.pack");
        // Two individually valid members must not claim the same SHA-1
        // filename, even if their separately committed SHA-256 digests differ.
        if export_files.contains_key(&pack_path) {
            return Err(Refusal::DuplicatePack);
        }
        export_files.insert(pack_path, Cow::Borrowed(bytes.pack));
        export_files.insert(
            format!("objects/pack/{name}.idx"),
            Cow::Borrowed(bytes.index),
        );
        writeln!(pack_listing, "P {name}.pack").expect("formatting a string succeeds");
        for object in decoded {
            match loaded.entry(object.id) {
                Entry::Vacant(entry) => {
                    entry.insert(object);
                }
                Entry::Occupied(entry)
                    if entry.get().kind == object.kind
                        && entry.get().contents == object.contents => {}
                Entry::Occupied(_) => return Err(Refusal::ConflictingObject),
            }
        }
    }

    let refs = std::str::from_utf8(candidate.refs).map_err(|_| Refusal::Selection)?;
    let head = std::str::from_utf8(candidate.head).map_err(|_| Refusal::Selection)?;
    let (_, roots) =
        parse_snapshot_inventory(FORMAT, refs, head).map_err(|_| Refusal::Selection)?;

    let mut remaining_links = 4 * limits.objects;
    let mut remaining_bytes = GRAPH_READ_BYTES;
    #[cfg(test)]
    let mut reachable_ids = std::collections::BTreeSet::new();
    let reachable =
        Repository::verify_offline_object_closure(FORMAT, &roots, limits.objects, |id| {
            remaining_links = remaining_links
                .checked_sub(1)
                .ok_or(RepositoryError::TooManyFiles)?;
            let object = loaded.get(&id).ok_or(RepositoryError::ReferenceMissing)?;
            remaining_bytes = remaining_bytes
                .checked_sub(object.contents.len())
                .ok_or(RepositoryError::FileTooLarge)?;
            #[cfg(test)]
            reachable_ids.insert(id);
            Ok((object.kind, &object.contents[..]))
        })
        .map_err(Refusal::Closure)?;

    let mut info_refs = String::new();
    for (name, id) in &roots {
        writeln!(info_refs, "{}	{}", id.to_hex(), name.as_str())
            .expect("formatting a string succeeds");
    }
    pack_listing.push('\n');
    export_files.insert(
        "HEAD".into(),
        Cow::Owned(format!("ref: {head}").into_bytes()),
    );
    export_files.insert("info/refs".into(), Cow::Owned(info_refs.into_bytes()));
    export_files.insert(
        "objects/info/packs".into(),
        Cow::Owned(pack_listing.into_bytes()),
    );

    Ok(CheckedPairs {
        export: ExportView {
            files: export_files,
        },
        statement: canonical_statement(candidate),
        encoded_bytes,
        objects,
        reachable,
        expansion_limit_bytes: limits.expanded_bytes,
        expansion_charged_bytes: limits.expanded_bytes - expanded_remaining,
        #[cfg(test)]
        reachable_ids,
        #[cfg(test)]
        decoded: loaded,
    })
}

#[cfg(test)]
mod tests {
    use mrml_git_core::{ObjectFormat, ObjectId, PackIndex, parse_pack_index_v2};

    use super::{OFFLINE_LIMITS, Refusal, add_pack_entries};

    const LEFT: u8 = 1;
    const RIGHT: u8 = 2;
    const SHA1_INDEX_ROW_BYTES: usize = 28;
    type Id = [u8; 20];

    #[derive(Clone, Copy)]
    struct MergeLimits {
        row_bytes: usize,
        pack_entries: usize,
        unique_objects: usize,
        head_slots: usize,
    }

    #[derive(Debug, Default, Eq, PartialEq)]
    struct MergeTotals {
        row_bytes: usize,
        pack_entries: usize,
        unique_objects: usize,
    }

    #[derive(Clone, Copy, Debug, Eq, PartialEq)]
    enum MergeRefusal {
        HeadSlots,
        RowBytes,
        PackEntries,
        UniqueObjects,
        RowUnavailable,
        MissingRequired(Id),
        WrongMembership,
    }

    // The caller supplies sorted, verified rows from each input. The merge
    // holds one lookahead per input and consumes the oracle in lockstep.
    // Reader failure returns no completed totals.
    fn check_sorted_rows(
        left: impl Iterator<Item = Result<Id, MergeRefusal>>,
        right: impl Iterator<Item = Result<Id, MergeRefusal>>,
        mut expected: impl Iterator<Item = (Id, u8)>,
        limits: MergeLimits,
    ) -> Result<MergeTotals, MergeRefusal> {
        if limits.head_slots < 2 {
            return Err(MergeRefusal::HeadSlots);
        }
        let mut left = left.peekable();
        let mut right = right.peekable();
        let mut totals = MergeTotals::default();

        loop {
            let heads = (
                left.peek().copied().transpose()?,
                right.peek().copied().transpose()?,
            );
            let (id, members) = match heads {
                (Some(left), Some(right)) if left == right => (left, LEFT | RIGHT),
                (Some(left), Some(right)) if left < right => (left, LEFT),
                (_, Some(right)) => (right, RIGHT),
                (Some(left), None) => (left, LEFT),
                (None, None) => break,
            };
            let entries = members.count_ones() as usize;
            let pack_entries = add_pack_entries(totals.pack_entries, entries, limits.pack_entries)
                .map_err(|_| MergeRefusal::PackEntries)?;
            let row_bytes = totals
                .row_bytes
                .checked_add(entries * SHA1_INDEX_ROW_BYTES)
                .filter(|&bytes| bytes <= limits.row_bytes)
                .ok_or(MergeRefusal::RowBytes)?;

            let Some((required, required_members)) = expected.next() else {
                return Err(MergeRefusal::WrongMembership);
            };
            match id.cmp(&required) {
                core::cmp::Ordering::Greater => return Err(MergeRefusal::MissingRequired(required)),
                core::cmp::Ordering::Equal if members == required_members => {}
                _ => return Err(MergeRefusal::WrongMembership),
            }
            if totals.unique_objects == limits.unique_objects {
                return Err(MergeRefusal::UniqueObjects);
            }

            if members & LEFT != 0 {
                let _ = left.next();
            }
            if members & RIGHT != 0 {
                let _ = right.next();
            }
            totals.pack_entries = pack_entries;
            totals.row_bytes = row_bytes;
            totals.unique_objects += 1;
        }

        if let Some((required, _)) = expected.next() {
            return Err(MergeRefusal::MissingRequired(required));
        }
        Ok(totals)
    }

    fn check_sorted_fixture_merge(
        left_pages: &[&[Id]],
        right_pages: &[&[Id]],
        expected: &[(Id, u8)],
        limits: MergeLimits,
    ) -> Result<MergeTotals, MergeRefusal> {
        check_sorted_rows(
            left_pages.iter().flat_map(|page| page.iter().copied()).map(Ok),
            right_pages.iter().flat_map(|page| page.iter().copied()).map(Ok),
            expected.iter().copied(),
            limits,
        )
    }

    #[test]
    fn fallible_sorted_merge_pulls_rows_without_materializing_inputs() {
        let id = |value| {
            let mut bytes = [0; 20];
            bytes[19] = value;
            bytes
        };
        let exact = MergeLimits {
            row_bytes: 128 * SHA1_INDEX_ROW_BYTES,
            pack_entries: 128,
            unique_objects: 96,
            head_slots: 2,
        };
        let check = |unavailable: Option<u8>| {
            check_sorted_rows(
                (1..=64).map(|value| Ok(id(value))),
                (33..=96).map(|value| {
                    if unavailable == Some(value) {
                        return Err(MergeRefusal::RowUnavailable);
                    }
                    Ok(id(value))
                }),
                (1..=96).map(|value| {
                    let members = match value {
                        1..=32 => LEFT,
                        33..=64 => LEFT | RIGHT,
                        _ => RIGHT,
                    };
                    (id(value), members)
                }),
                exact,
            )
        };
        assert_eq!(
            check(None),
            Ok(MergeTotals {
                row_bytes: 128 * SHA1_INDEX_ROW_BYTES,
                pack_entries: 128,
                unique_objects: 96,
            }),
        );
        assert_eq!(check(Some(96)), Err(MergeRefusal::RowUnavailable));
    }

    #[test]
    fn sorted_two_input_merge_preserves_membership_across_pages() {
        const FIRST: Id = [1; 20];
        const SHARED: Id = [2; 20];
        const ABSENT: Id = [3; 20];
        const LAST: Id = [4; 20];
        // The right cursor must advance to a new page to see SHARED
        // while the left cursor is still at the end of its first page.
        let left: &[&[Id]] = &[&[SHARED], &[LAST]];
        let right: &[&[Id]] = &[&[FIRST], &[SHARED]];
        let expected = [(FIRST, RIGHT), (SHARED, LEFT | RIGHT), (LAST, LEFT)];
        let exact = MergeLimits {
            row_bytes: 112,
            pack_entries: 4,
            unique_objects: 3,
            head_slots: 2,
        };
        let check = |expected: &[(Id, u8)], limits| {
            check_sorted_fixture_merge(left, right, expected, limits)
        };

        assert_eq!(
            check(&expected, exact),
            Ok(MergeTotals { row_bytes: 112, pack_entries: 4, unique_objects: 3 }),
        );
        assert_eq!(
            check(&[(FIRST, RIGHT), (SHARED, LEFT | RIGHT), (ABSENT, LEFT), (LAST, LEFT)], exact),
            Err(MergeRefusal::MissingRequired(ABSENT)),
        );
        assert_eq!(
            check(&[(FIRST, RIGHT), (SHARED, LEFT), (LAST, LEFT)], exact),
            Err(MergeRefusal::WrongMembership),
        );
        for (limits, refusal) in [
            (MergeLimits { row_bytes: 111, ..exact }, MergeRefusal::RowBytes),
            (MergeLimits { pack_entries: 3, ..exact }, MergeRefusal::PackEntries),
            (MergeLimits { unique_objects: 2, ..exact }, MergeRefusal::UniqueObjects),
            (MergeLimits { head_slots: 1, ..exact }, MergeRefusal::HeadSlots),
        ] {
            assert_eq!(check(&expected, limits), Err(refusal));
        }
    }

    #[cfg(feature = "paged_index_fixture")]
    #[test]
    fn stock_paged_indexes_feed_fallible_merge_under_one_budget() {
        use mrml_git_core::with_stock_paged_index_rows;
        use std::cell::Cell;

        let id = |hex| sha1_id(ObjectId::parse(hex).unwrap());
        let shared = id("36d523c2bdbad462d28b3872ae505ddc5fce9f1b");
        let expected = [
            (id("2e65268ea0ef831df056ebadd124f4f378202220"), LEFT),
            (shared, LEFT | RIGHT),
            (id("4b825dc642cb6eb9a060e54bf8d69288fbee4904"), LEFT),
        ];
        let row_id = |entry: mrml_git_core::PackIndexEntry, shared_offset| {
            let object = sha1_id(entry.id);
            if object == shared {
                assert_eq!((entry.offset, entry.crc32), (shared_offset, 0xda61_ea2d));
            }
            object
        };
        let compare = |remaining: &Cell<usize>| {
            with_stock_paged_index_rows(remaining, |cold, incremental| {
                check_sorted_rows(
                    cold.map(|row| {
                        row.map(|entry| row_id(entry, 145)).map_err(|_| MergeRefusal::RowUnavailable)
                    }),
                    incremental.map(|row| {
                        row.map(|entry| row_id(entry, 12)).map_err(|_| MergeRefusal::RowUnavailable)
                    }),
                    expected.into_iter(),
                    MergeLimits { row_bytes: 112, pack_entries: 4, unique_objects: 3, head_slots: 2 },
                )
            })
        };

        // Both digest passes (1,156 + 1,100), both opens (2,292 + 2,180),
        // then two cold pages and one incremental page (56 + 28 + 28).
        let exact = Cell::new(6840);
        assert_eq!(
            compare(&exact),
            Ok(Ok(MergeTotals { row_bytes: 112, pack_entries: 4, unique_objects: 3 })),
        );
        assert_eq!(exact.get(), 0);

        let short = Cell::new(6839);
        assert_eq!(compare(&short), Ok(Err(MergeRefusal::RowUnavailable)));
        assert_eq!(short.get(), 3); // The final four-byte offset read refuses.
    }

    fn read_stock_index<const BYTES: usize>(
        root: &std::path::Path,
        name: &str,
        sha256: &str,
        entries: u32,
    ) -> PackIndex {
        let path = root.join(name);
        let mut file = mrml_runtime::File::open_regular(path.to_str().unwrap()).unwrap();
        assert_eq!(file.len().unwrap(), BYTES as u64);
        let mut bytes = [0; BYTES];
        file.read_exact(&mut bytes).unwrap();
        assert_eq!(ObjectFormat::Sha256.hash_bytes(&bytes).to_hex().as_str(), sha256);
        parse_pack_index_v2(ObjectFormat::Sha1, &bytes, entries).unwrap()
    }

    fn sha1_id(id: ObjectId) -> Id {
        id.as_bytes().try_into().unwrap()
    }

    #[test]
    #[ignore = "requires the exact retained stock indexes in MRML_GITD_STOCK_INDEX_ROOT"]
    fn stock_index_rows_preserve_both_locations_in_bounded_merge() {
        let root = std::path::PathBuf::from(std::env::var_os("MRML_GITD_STOCK_INDEX_ROOT").unwrap());
        assert!(root.is_absolute());
        let cold = read_stock_index::<1156>(
            &root,
            "sizing-00199fd77-lf-cold.idx",
            "ea55f8f84208d9e6dd71a0ce6f995f1eb77750cfd650071eac8c875490bec572",
            3,
        );
        let incremental = read_stock_index::<1100>(
            &root,
            "sizing-00199fd77-lf-incremental.idx",
            "1a22f8df7889237ac6c07f8755d310e93e90a2d85203f05457b554b3b8f10f33",
            1,
        );
        assert_eq!(cold.pack_checksum(), ObjectId::parse("a52a5284e8cc24d7ad78dd255ca009162236ead9").unwrap());
        assert_eq!(incremental.pack_checksum(), ObjectId::parse("72d8c7d9725c451c0aa918af67b13703f27b24d5").unwrap());

        let expected_id = |hex| sha1_id(ObjectId::parse(hex).unwrap());
        let first = expected_id("2e65268ea0ef831df056ebadd124f4f378202220");
        let shared = expected_id("36d523c2bdbad462d28b3872ae505ddc5fce9f1b");
        let absent = expected_id("36d523c2bdbad462d28b3872ae505ddc5fce9f1c");
        let last = expected_id("4b825dc642cb6eb9a060e54bf8d69288fbee4904");
        let [cold_first, cold_shared, cold_last] = cold.entries() else {
            panic!("expected three cold index rows");
        };
        let [incremental_shared] = incremental.entries() else {
            panic!("expected one incremental index row");
        };
        assert_eq!((sha1_id(cold_shared.id), cold_shared.offset, cold_shared.crc32), (shared, 145, 0xda61_ea2d));
        assert_eq!(
            (sha1_id(incremental_shared.id), incremental_shared.offset, incremental_shared.crc32),
            (shared, 12, 0xda61_ea2d),
        );

        // Use parsed per-input rows for the merge and the stock receipt for the oracle.
        let first_page = [sha1_id(cold_first.id), sha1_id(cold_shared.id)];
        let last_page = [sha1_id(cold_last.id)];
        let incremental_page = [sha1_id(incremental_shared.id)];
        let left: &[&[Id]] = &[&first_page, &last_page];
        let right: &[&[Id]] = &[&incremental_page];
        let expected = [(first, LEFT), (shared, LEFT | RIGHT), (last, LEFT)];
        let limits = MergeLimits {
            row_bytes: 112,
            pack_entries: 4,
            unique_objects: 3,
            head_slots: 2,
        };
        assert_eq!(
            check_sorted_fixture_merge(left, right, &expected, limits),
            Ok(MergeTotals { row_bytes: 112, pack_entries: 4, unique_objects: 3 }),
        );
        assert_eq!(
            check_sorted_fixture_merge(
                left,
                right,
                &[expected[0], expected[1], (absent, LEFT), expected[2]],
                limits,
            ),
            Err(MergeRefusal::MissingRequired(absent)),
        );
    }

    #[test]
    fn aggregate_pack_entries_fit_at_65536_and_refuse_at_65537() {
        let limit = OFFLINE_LIMITS.objects;
        assert_eq!(limit, 65_536);
        let first = add_pack_entries(0, 32_768, limit).unwrap();
        assert_eq!(add_pack_entries(first, 32_768, limit), Ok(65_536));
        assert_eq!(add_pack_entries(0, 32_769, limit), Ok(32_769));
        assert_eq!(
            add_pack_entries(first, 32_769, limit),
            Err(Refusal::AggregateObjects)
        );
    }
}

fn canonical_statement(candidate: &Candidate<'_>) -> String {
    let mut statement = format!(
        "MRML offline SHA-1 multi-pack candidate v1\nrepository-sha256={}\ngeneration={}\nrefs-sha256={}\nhead-sha256={}\npairs={}\n",
        hex(&Sha256::digest(candidate.repository.as_bytes())),
        candidate.generation,
        hex(&Sha256::digest(candidate.refs)),
        hex(&Sha256::digest(candidate.head)),
        candidate.pairs.len(),
    );
    for record in candidate.pairs {
        writeln!(
            statement,
            "pair={} {} {} {} {}",
            record.pack_bytes,
            record.index_bytes,
            record.objects,
            hex(&record.pack_sha256),
            hex(&record.index_sha256),
        )
        .expect("formatting a string succeeds");
    }
    statement
}

pub(super) fn hex(digest: &[u8; 32]) -> String {
    digest.iter().map(|byte| format!("{byte:02x}")).collect()
}
