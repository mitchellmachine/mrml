//! Explicit Linux CLI check over the shared stock-derived ref inventories.

#[path = "../../../services/gitd/tests/mirror_ref_count_inputs.rs"]
mod stock;

use std::{
    env, fs,
    io::{Read, Write},
    os::unix::fs::DirBuilderExt,
    path::{Path, PathBuf},
    process::{Command, Output, Stdio},
};

type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;
const COMMAND: &str = "mirror-ref-counts-v1";
const HEAD_COMMAND: &str = "mirror-head-inventory-v1";
const SUMMARY_UNAVAILABLE: &str = concat!(
    "inventory_input=unavailable inventory_refs=unknown inventory_head=unknown ",
    "inventory_format=unknown previous_generation=unknown candidate_generation=unknown ",
    "previous_refs=unknown candidate_refs=unknown",
);
const CHANGED: &str =
    "previous_refs=3 candidate_refs=4 added=2 moved=1 removed=1 unchanged=1 head_changed=true";
const UNCHANGED: &str =
    "previous_refs=3 candidate_refs=3 added=0 moved=0 removed=0 unchanged=3 head_changed=false";
const HEAD_ONLY: &str =
    "previous_refs=4 candidate_refs=4 added=0 moved=0 removed=0 unchanged=4 head_changed=true";

struct Scratch(PathBuf);

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn assert_case(
    cli: &Path,
    root: &Path,
    name: &str,
    args: &[&str],
    status: i32,
    record: &str,
) -> Result<Vec<u8>> {
    let output = run_cli(cli, root, args)?;
    verify_output(name, &output, status, &format!("{record}\n"), "")?;
    println!("{name} exit={status} {record}");
    Ok(output.stdout)
}

fn run_cli(cli: &Path, root: &Path, args: &[&str]) -> Result<Output> {
    Ok(Command::new(cli)
        .current_dir(root)
        .env_clear()
        .args(args)
        .output()?)
}

fn verify_output(name: &str, output: &Output, status: i32, stdout: &str, stderr: &str) -> Result<()> {
    if output.status.code() != Some(status)
        || output.stdout != stdout.as_bytes()
        || output.stderr != stderr.as_bytes()
    {
        return Err(format!("{name}: unexpected exit {} or output, expected exit {status} and exact streams", output.status).into());
    }
    Ok(())
}

fn assert_summary(summary: &Path, root: &Path, label: &str, raw: &[u8], inventory: &str) -> Result<()> {
    let mut child = Command::new(summary)
        .current_dir(root)
        .env_clear()
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    child.stdin.take().ok_or("missing summary stdin")?.write_all(raw)?;
    let output = child.wait_with_output()?;
    let expected = format!(
        "mirror-readout-summary-v1 pointer=unknown pointer_generation=unknown \
         pointer_format=unknown {inventory} preview_input=missing preview=unknown \
         association=unchecked object=unchecked backing=unverified admission=not-assessed"
    );
    verify_output(label, &output, 0, &format!("{expected}\n"), "")?;
    println!("{label} summary exit=0 {expected}");
    Ok(())
}

/// Feed the actual counts record to the portable summary and keep both outputs visible.
fn counts_to_summary(cli: &Path, summary: &Path, root: &Path) -> Result<()> {
    if !root.is_absolute() || fs::read_dir(root)?.next().is_some() {
        return Err("expected an empty absolute fixture directory".into());
    }
    let [sha1, _] = stock::inventories();
    let files = [("refs.txt", sha1.previous.as_str()), ("HEAD.txt", stock::PREVIOUS_HEAD)];
    for (name, bytes) in files {
        fs::write(root.join(name), bytes)?;
    }

    let ok = format!("result=ok format=sha1 previous=7 candidate=9 {UNCHANGED}");
    let unchanged = concat!(
        "inventory_input=reported inventory_refs=unchanged inventory_head=unchanged ",
        "inventory_format=sha1 previous_generation=7 candidate_generation=9 ",
        "previous_refs=3 candidate_refs=3",
    );

    for (label, previous_refs, candidate_refs, status, report, inventory) in [
        ("same", "refs.txt", "refs.txt", 0, ok.as_str(), unchanged),
        ("missing-previous", "missing.txt", "refs.txt", 2, "result=invalid-previous", SUMMARY_UNAVAILABLE),
        ("missing-candidate", "refs.txt", "missing.txt", 2, "result=invalid-candidate", SUMMARY_UNAVAILABLE),
    ] {
        let raw = assert_case(
            cli,
            root,
            label,
            &[
                COMMAND, "owner/fixture", "sha1", "7", "9",
                previous_refs, "HEAD.txt", candidate_refs, "HEAD.txt",
            ],
            status,
            &format!("{COMMAND} {report} input=unverified"),
        )?;
        assert_summary(summary, root, label, &raw, inventory)?;
    }
    assert_inventory_inputs(root, &files)
}

fn read_capture(root: &Path, name: &str) -> Result<String> {
    const LIMIT: u64 = 1024;
    let path = root.join(name);
    if !fs::symlink_metadata(&path)?.is_file() {
        return Err("expected a regular stock fixture capture".into());
    }
    let mut bytes = String::new();
    fs::File::open(path)?.take(LIMIT + 1).read_to_string(&mut bytes)?;
    if bytes.len() as u64 > LIMIT {
        return Err("stock fixture capture exceeds 1024 bytes".into());
    }
    Ok(bytes)
}

fn first_ref_to_summary(cli: &Path, summary: &Path, root: &Path) -> Result<()> {
    if !root.is_absolute() {
        return Err("expected an absolute stock fixture directory".into());
    }
    for (format, width) in [("sha1", 40), ("sha256", 64)] {
        let dir = root.join(format);
        if !fs::symlink_metadata(&dir)?.is_dir() {
            return Err("expected a local stock fixture subdirectory".into());
        }
        let names = ["unborn.refs", "first.refs", "moved.refs", "stock.HEAD", "symbolic.HEAD"];
        let [unborn, first, moved, stock_head, symbolic_head] =
            names.map(|name| read_capture(&dir, name));
        let (unborn, first, moved, stock_head, symbolic_head) =
            (unborn?, first?, moved?, stock_head?, symbolic_head?);
        if !unborn.is_empty()
            || stock_head != "ref: refs/heads/main\n"
            || symbolic_head != stock::PREVIOUS_HEAD
            || first == moved
        {
            return Err("expected an unborn main followed by two distinct first-branch tips".into());
        }
        let tip = |refs: &str| -> Result<String> {
            let tip = refs.strip_prefix("refs/heads/main ")
                .and_then(|row| row.strip_suffix('\n'))
                .filter(|id| id.len() == width && id.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)))
                .ok_or("expected one stock main ref row in the selected object format")?;
            Ok(tip.to_owned())
        };
        let files = names.into_iter().zip([
            unborn.as_str(), first.as_str(), moved.as_str(), stock_head.as_str(), symbolic_head.as_str(),
        ]).collect::<Vec<_>>();
        assert_inventory_inputs(&dir, &files)?;
        let head_record = format!("{HEAD_COMMAND} result=ok input=unverified object=unchecked");
        assert_case(cli, &dir, &format!("{format}-unborn"),
            &[HEAD_COMMAND, format, "unborn.refs", "stock.HEAD"], 0,
            &format!("{head_record} head_state=symbolic-no-ref-row head=refs/heads/main"))?;
        for (state, refs) in [("first", first.as_str()), ("moved", moved.as_str())] {
            assert_case(cli, &dir, &format!("{format}-{state}"),
                &[HEAD_COMMAND, format, &format!("{state}.refs"), "stock.HEAD"], 0,
                &format!("{head_record} head_state=symbolic-declared head=refs/heads/main tip={}", tip(refs)?))?;
        }

        let counts_args = |previous, candidate| [
            COMMAND, "owner/fixture", format, "7", "9",
            previous, "symbolic.HEAD", candidate, "symbolic.HEAD",
        ];
        let early = run_cli(cli, &dir, &counts_args("unborn.refs", "first.refs"))?;
        let hint = concat!(
            "mirror-ref-counts-v1: the supplied previous inventory has no ref rows and has a symbolic HEAD. ",
            "Use mirror-head-inventory-v1 to inspect the supplied files.\n",
        );
        verify_output(&format!("{format}-unborn-counts"), &early, 2, "", hint)?;
        println!("{format}-unborn-counts exit=2 stdout=empty stderr={}", hint.trim_end());
        assert_summary(summary, &dir, &format!("{format}-unborn-counts"), &early.stdout, concat!(
            "inventory_input=missing inventory_refs=unknown inventory_head=unknown ",
            "inventory_format=unknown previous_generation=unknown candidate_generation=unknown ",
            "previous_refs=unknown candidate_refs=unknown",
        ))?;

        let changed = assert_case(cli, &dir, &format!("{format}-moved-counts"),
            &counts_args("first.refs", "moved.refs"), 0, &format!(
                "{COMMAND} result=ok format={format} previous=7 candidate=9 previous_refs=1 \
                 candidate_refs=1 added=0 moved=1 removed=0 unchanged=0 head_changed=false input=unverified"
            ))?;
        assert_summary(summary, &dir, &format!("{format}-moved-counts"), &changed, &format!(
            "inventory_input=reported inventory_refs=changed inventory_head=unchanged \
             inventory_format={format} previous_generation=7 candidate_generation=9 previous_refs=1 candidate_refs=1"
        ))?;

        assert_case(cli, &dir, &format!("{format}-missing-head-input"),
            &[HEAD_COMMAND, format, "missing.refs", "stock.HEAD"], 2,
            &format!("{HEAD_COMMAND} result=invalid-input input=unverified object=unchecked"))?;
        let missing = assert_case(cli, &dir, &format!("{format}-missing-counts"),
            &counts_args("missing.refs", "moved.refs"), 2,
            &format!("{COMMAND} result=invalid-previous input=unverified"))?;
        assert_summary(summary, &dir, &format!("{format}-missing-counts"), &missing, SUMMARY_UNAVAILABLE)?;
        assert_inventory_inputs(&dir, &files)?;
    }
    Ok(())
}

fn lost_head_to_summary(cli: &Path, summary: &Path, root: &Path) -> Result<()> {
    if !root.is_absolute() {
        return Err("expected an absolute stock fixture directory".into());
    }
    for (format, width) in [("sha1", 40), ("sha256", 64)] {
        let dir = root.join(format);
        if !fs::symlink_metadata(&dir)?.is_dir() {
            return Err("expected a local stock fixture subdirectory".into());
        }
        let previous = read_capture(&dir, "previous.refs")?;
        let remaining = read_capture(&dir, "remaining.refs")?;
        let stock_head = read_capture(&dir, "stock.HEAD")?;
        let symbolic_head = read_capture(&dir, "symbolic.HEAD")?;
        let (main, other) = previous.split_once('\n').ok_or("expected two previous ref rows")?;
        let tip = main.strip_prefix("refs/heads/main ")
            .filter(|id| id.len() == width && id.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)))
            .ok_or("expected a stock main ref row in the selected object format")?;
        if other != remaining
            || remaining != format!("refs/heads/topic {tip}\n")
            || stock_head != "ref: refs/heads/main\n"
            || symbolic_head != stock::PREVIOUS_HEAD
        {
            return Err("expected only the main ref row to disappear while symbolic HEAD stays on main".into());
        }
        let files = [
            ("previous.refs", previous.as_str()),
            ("remaining.refs", remaining.as_str()),
            ("stock.HEAD", stock_head.as_str()),
            ("symbolic.HEAD", symbolic_head.as_str()),
        ];
        assert_inventory_inputs(&dir, &files)?;
        let head_record = format!("{HEAD_COMMAND} result=ok input=unverified object=unchecked");
        assert_case(cli, &dir, &format!("{format}-lost-head"),
            &[HEAD_COMMAND, format, "remaining.refs", "stock.HEAD"], 0,
            &format!("{head_record} head_state=symbolic-no-ref-row head=refs/heads/main"))?;
        assert_case(cli, &dir, &format!("{format}-missing-head-input"),
            &[HEAD_COMMAND, format, "missing.refs", "stock.HEAD"], 2,
            &format!("{HEAD_COMMAND} result=invalid-input input=unverified object=unchecked"))?;

        let counts_args = |candidate| [
            COMMAND, "owner/fixture", format, "7", "9",
            "previous.refs", "symbolic.HEAD", candidate, "symbolic.HEAD",
        ];
        let refused = assert_case(cli, &dir, &format!("{format}-lost-head-counts"),
            &counts_args("remaining.refs"), 2,
            &format!("{COMMAND} result=invalid-candidate input=unverified"))?;
        assert_summary(summary, &dir, &format!("{format}-lost-head-counts"), &refused, SUMMARY_UNAVAILABLE)?;

        assert_case(cli, &dir, &format!("{format}-previous-head"),
            &[HEAD_COMMAND, format, "previous.refs", "stock.HEAD"], 0,
            &format!("{head_record} head_state=symbolic-declared head=refs/heads/main tip={tip}"))?;
        let unchanged = assert_case(cli, &dir, &format!("{format}-previous-counts"),
            &counts_args("previous.refs"), 0, &format!(
                "{COMMAND} result=ok format={format} previous=7 candidate=9 previous_refs=2 \
                 candidate_refs=2 added=0 moved=0 removed=0 unchanged=2 head_changed=false input=unverified"
            ))?;
        assert_summary(summary, &dir, &format!("{format}-previous-counts"), &unchanged, &format!(
            "inventory_input=reported inventory_refs=unchanged inventory_head=unchanged \
             inventory_format={format} previous_generation=7 candidate_generation=9 previous_refs=2 candidate_refs=2"
        ))?;
        assert_inventory_inputs(&dir, &files)?;
    }
    Ok(())
}

fn main_ref_tip(refs: &str, width: usize) -> Result<&str> {
    refs.strip_prefix("refs/heads/main ")
        .and_then(|row| row.strip_suffix('\n'))
        .filter(|id| {
            id.len() == width && id.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        })
        .ok_or_else(|| "expected one stock main ref row in the selected object format".into())
}

fn detached_head_to_summary(cli: &Path, summary: &Path, root: &Path) -> Result<()> {
    if !root.is_absolute() {
        return Err("expected an absolute stock fixture directory".into());
    }
    for (format, width) in [("sha1", 40), ("sha256", 64)] {
        let dir = root.join(format);
        if !fs::symlink_metadata(&dir)?.is_dir() {
            return Err("expected a local stock fixture subdirectory".into());
        }
        let previous = read_capture(&dir, "previous.refs")?;
        let moved = read_capture(&dir, "moved.refs")?;
        let detached_head = read_capture(&dir, "detached.HEAD")?;
        let symbolic_head = read_capture(&dir, "symbolic.HEAD")?;
        let previous_tip = main_ref_tip(&previous, width)?;
        let moved_tip = main_ref_tip(&moved, width)?;
        if previous_tip == moved_tip
            || detached_head.strip_suffix('\n') != Some(previous_tip)
            || symbolic_head != stock::PREVIOUS_HEAD
        {
            return Err("expected detached HEAD at the previous tip and a distinct moved main ref".into());
        }
        let files = [
            ("previous.refs", previous.as_str()),
            ("moved.refs", moved.as_str()),
            ("detached.HEAD", detached_head.as_str()),
            ("symbolic.HEAD", symbolic_head.as_str()),
        ];
        assert_inventory_inputs(&dir, &files)?;
        let head_record = format!("{HEAD_COMMAND} result=ok input=unverified object=unchecked");
        assert_case(cli, &dir, &format!("{format}-detached"),
            &[HEAD_COMMAND, format, "moved.refs", "detached.HEAD"], 0,
            &format!("{head_record} head_state=detached tip={previous_tip}"))?;
        assert_case(cli, &dir, &format!("{format}-missing-head-input"),
            &[HEAD_COMMAND, format, "missing.refs", "detached.HEAD"], 2,
            &format!("{HEAD_COMMAND} result=invalid-input input=unverified object=unchecked"))?;

        let counts_args = |candidate_head| [
            COMMAND, "owner/fixture", format, "7", "9",
            "previous.refs", "symbolic.HEAD", "moved.refs", candidate_head,
        ];
        let refused = assert_case(cli, &dir, &format!("{format}-detached-counts"),
            &counts_args("detached.HEAD"), 2,
            &format!("{COMMAND} result=invalid-candidate input=unverified"))?;
        assert_summary(summary, &dir, &format!("{format}-detached-counts"), &refused, SUMMARY_UNAVAILABLE)?;

        for (label, refs, tip) in [
            ("previous-head", "previous.refs", previous_tip),
            ("moved-symbolic-head", "moved.refs", moved_tip),
        ] {
            assert_case(cli, &dir, &format!("{format}-{label}"),
                &[HEAD_COMMAND, format, refs, "symbolic.HEAD"], 0,
                &format!("{head_record} head_state=symbolic-declared head=refs/heads/main tip={tip}"))?;
        }
        let changed = assert_case(cli, &dir, &format!("{format}-symbolic-counts"),
            &counts_args("symbolic.HEAD"), 0, &format!(
                "{COMMAND} result=ok format={format} previous=7 candidate=9 previous_refs=1 \
                 candidate_refs=1 added=0 moved=1 removed=0 unchanged=0 head_changed=false input=unverified"
            ))?;
        assert_summary(summary, &dir, &format!("{format}-symbolic-counts"), &changed, &format!(
            "inventory_input=reported inventory_refs=changed inventory_head=unchanged \
             inventory_format={format} previous_generation=7 candidate_generation=9 previous_refs=1 candidate_refs=1"
        ))?;
        assert_inventory_inputs(&dir, &files)?;
    }
    Ok(())
}

fn branch_changes_to_summary(cli: &Path, summary: &Path, root: &Path) -> Result<()> {
    if !root.is_absolute() {
        return Err("expected an absolute stock fixture directory".into());
    }
    for (format, width) in [("sha1", 40), ("sha256", 64)] {
        let dir = root.join(format);
        if !fs::symlink_metadata(&dir)?.is_dir() {
            return Err("expected a local stock fixture subdirectory".into());
        }
        let previous = read_capture(&dir, "previous.refs")?;
        let created = read_capture(&dir, "created.refs")?;
        let deleted = read_capture(&dir, "deleted.refs")?;
        let head = read_capture(&dir, "symbolic.HEAD")?;
        let main = previous.split_inclusive('\n').next().ok_or("missing main ref row")?;
        let tip = main_ref_tip(main, width)?;
        let old = format!("refs/heads/old {tip}\n");
        let new = format!("refs/heads/new {tip}\n");
        if head != stock::PREVIOUS_HEAD
            || previous != format!("{main}{old}")
            || created != format!("{main}{new}{old}")
            || deleted != format!("{main}{new}")
        {
            return Err("expected new to appear and old to disappear without a tip or HEAD change".into());
        }
        let files = [
            ("previous.refs", previous.as_str()),
            ("created.refs", created.as_str()),
            ("deleted.refs", deleted.as_str()),
            ("symbolic.HEAD", head.as_str()),
        ];
        assert_inventory_inputs(&dir, &files)?;
        for (label, before, after, previous_refs, candidate_refs, added, removed, unchanged) in [
            ("branch-created", "previous.refs", "created.refs", 2, 3, 1, 0, 2),
            ("branch-deleted", "created.refs", "deleted.refs", 3, 2, 0, 1, 2),
            ("branch-replaced", "previous.refs", "deleted.refs", 2, 2, 1, 1, 1),
        ] {
            let label = format!("{format}-{label}");
            let raw = assert_case(cli, &dir, &label,
                &[COMMAND, "owner/fixture", format, "7", "9",
                  before, "symbolic.HEAD", after, "symbolic.HEAD"],
                0, &format!(
                    "{COMMAND} result=ok format={format} previous=7 candidate=9 previous_refs={previous_refs} \
                     candidate_refs={candidate_refs} added={added} moved=0 removed={removed} unchanged={unchanged} \
                     head_changed=false input=unverified"
                ))?;
            assert_summary(summary, &dir, &label, &raw, &format!(
                "inventory_input=reported inventory_refs=changed inventory_head=unchanged \
                 inventory_format={format} previous_generation=7 candidate_generation=9 \
                 previous_refs={previous_refs} candidate_refs={candidate_refs}"
            ))?;
        }
        assert_inventory_inputs(&dir, &files)?;
    }
    Ok(())
}

fn ref_repack_to_summary(cli: &Path, summary: &Path, root: &Path) -> Result<()> {
    const NESTED_HEAD: &str = "refs/heads/topic/review";
    if !root.is_absolute() {
        return Err("expected an absolute stock fixture directory".into());
    }
    for format in ["sha1", "sha256"] {
        let dir = root.join(format);
        if !fs::symlink_metadata(&dir)?.is_dir() {
            return Err("expected a local stock fixture subdirectory".into());
        }
        let loose = read_capture(&dir, "loose.refs")?;
        let packed = read_capture(&dir, "packed.refs")?;
        let loose_head = read_capture(&dir, "loose.HEAD")?;
        let packed_head = read_capture(&dir, "packed.HEAD")?;
        let names = ["refs/heads/main", NESTED_HEAD, "refs/heads/topic/sibling"];
        let mut rows = loose.lines().filter_map(|row| row.split_once(' '));
        if loose != packed
            || loose_head != format!("{NESTED_HEAD}\n")
            || loose_head != packed_head
            || !rows.clone().map(|(name, _)| name).eq(names)
        {
            return Err("expected identical stock inventories and an unchanged nested symbolic HEAD".into());
        }
        let tip = rows.find_map(|(name, tip)| (name == NESTED_HEAD).then_some(tip))
            .ok_or("missing nested HEAD ref row")?;
        let files = [
            ("loose.refs", loose.as_str()),
            ("packed.refs", packed.as_str()),
            ("loose.HEAD", loose_head.as_str()),
            ("packed.HEAD", packed_head.as_str()),
        ];
        assert_inventory_inputs(&dir, &files)?;
        for (layout, refs, head) in [
            ("loose", "loose.refs", "loose.HEAD"),
            ("packed", "packed.refs", "packed.HEAD"),
        ] {
            assert_case(cli, &dir, &format!("{format}-{layout}-head"),
                &[HEAD_COMMAND, format, refs, head], 0,
                &format!("{HEAD_COMMAND} result=ok input=unverified object=unchecked \
                         head_state=symbolic-declared head={NESTED_HEAD} tip={tip}"))?;
        }
        let label = format!("{format}-ref-repack");
        let raw = assert_case(cli, &dir, &label,
            &[COMMAND, "owner/fixture", format, "7", "9",
              "loose.refs", "loose.HEAD", "packed.refs", "packed.HEAD"],
            0, &format!(
                "{COMMAND} result=ok format={format} previous=7 candidate=9 previous_refs=3 \
                 candidate_refs=3 added=0 moved=0 removed=0 unchanged=3 head_changed=false input=unverified"
            ))?;
        assert_summary(summary, &dir, &label, &raw, &format!(
            "inventory_input=reported inventory_refs=unchanged inventory_head=unchanged \
             inventory_format={format} previous_generation=7 candidate_generation=9 previous_refs=3 candidate_refs=3"
        ))?;
        assert_inventory_inputs(&dir, &files)?;
    }
    Ok(())
}

fn mixed_branches_to_summary(cli: &Path, summary: &Path, root: &Path) -> Result<()> {
    use mrml_git_core::{ObjectFormat, ObjectId};
    use mrml_gitd::{
        ExpectedSnapshotTransition, RefChange, RefCounts, SnapshotInventory, compare_snapshot_inventories,
    };
    use mrml_gitd_edge::RepositoryIdentity;

    if !root.is_absolute() {
        return Err("expected an absolute stock fixture directory".into());
    }
    let repository = RepositoryIdentity::parse("owner/fixture").map_err(|_| "invalid fixture repository label")?;
    for format in [ObjectFormat::Sha1, ObjectFormat::Sha256] {
        let label = format.name();
        let dir = root.join(label);
        if !fs::symlink_metadata(&dir)?.is_dir() {
            return Err("expected a local stock fixture subdirectory".into());
        }
        let previous = read_capture(&dir, "previous.refs")?;
        let candidate = read_capture(&dir, "candidate.refs")?;
        let head = read_capture(&dir, "symbolic.HEAD")?;
        let main_tip = |refs: &str| -> Result<String> {
            let row = refs.split_inclusive('\n').next().ok_or("missing main ref row")?;
            Ok(main_ref_tip(row, format.hash_len() * 2)?.to_owned())
        };
        let old = main_tip(&previous)?;
        let new = main_tip(&candidate)?;
        if old == new
            || head != stock::PREVIOUS_HEAD
            || previous != format!("refs/heads/main {old}\nrefs/heads/old {old}\nrefs/heads/topic/keep {old}\n")
            || candidate != format!("refs/heads/main {new}\nrefs/heads/new {new}\nrefs/heads/topic/keep {old}\n")
        {
            return Err("expected moved main, one added and removed branch, and the same nested ref".into());
        }
        let files = [
            ("previous.refs", previous.as_str()),
            ("candidate.refs", candidate.as_str()),
            ("symbolic.HEAD", head.as_str()),
        ];
        assert_inventory_inputs(&dir, &files)?;

        let expected = ExpectedSnapshotTransition { repository: &repository, format, previous: 7, candidate: 9 };
        let inventory = |generation, refs| SnapshotInventory {
            repository: &repository, format, generation, refs, head: &head,
        };
        let comparison = compare_snapshot_inventories(
            expected, inventory(7, &previous), inventory(9, &candidate),
        ).map_err(|error| format!("typed comparison failed: {error:?}"))?;
        let old_id = ObjectId::parse_for(format, &old).ok_or("invalid old fixture tip")?;
        let new_id = ObjectId::parse_for(format, &new).ok_or("invalid new fixture tip")?;
        let expected_changes = [
            ("refs/heads/main", RefChange::Moved { previous: old_id, candidate: new_id }),
            ("refs/heads/new", RefChange::Added(new_id)),
            ("refs/heads/old", RefChange::Removed(old_id)),
        ];
        if comparison.counts != (RefCounts { added: 1, moved: 1, removed: 1, unchanged: 1 })
            || comparison.previous_head.as_str() != "refs/heads/main"
            || comparison.candidate_head != comparison.previous_head
            || !comparison.changes.iter().map(|delta| (delta.name.as_str(), &delta.change))
                .eq(expected_changes.iter().map(|(name, change)| (*name, change)))
        {
            return Err("typed changes, counts, or symbolic HEAD differ from the stock captures".into());
        }
        println!("{label}-mixed-delta moved=refs/heads/main:{old}:{new} added=refs/heads/new:{new} \
                  removed=refs/heads/old:{old} unchanged=refs/heads/topic/keep:{old} input=unverified");
        let case = format!("{label}-mixed-branches");
        let raw = assert_case(cli, &dir, &case,
            &[COMMAND, "owner/fixture", label, "7", "9",
              "previous.refs", "symbolic.HEAD", "candidate.refs", "symbolic.HEAD"],
            0, &format!(
                "{COMMAND} result=ok format={label} previous=7 candidate=9 {} \
                 head_changed=false input=unverified", comparison.counts
            ))?;
        assert_summary(summary, &dir, &case, &raw, &format!(
            "inventory_input=reported inventory_refs=changed inventory_head=unchanged \
             inventory_format={label} previous_generation=7 candidate_generation=9 previous_refs=3 candidate_refs=3"
        ))?;
        assert_inventory_inputs(&dir, &files)?;
    }
    Ok(())
}

fn head_contrast_to_summary(cli: &Path, summary: &Path, root: &Path) -> Result<()> {
    use mrml_git_core::{ObjectFormat, ObjectId};
    use mrml_gitd::{DeclaredHead, inspect_declared_head};

    if !root.is_absolute() {
        return Err("expected an absolute stock fixture directory".into());
    }
    for format in [ObjectFormat::Sha1, ObjectFormat::Sha256] {
        let label = format.name();
        let dir = root.join(label);
        if !fs::symlink_metadata(&dir)?.is_dir() {
            return Err("expected a local stock fixture subdirectory".into());
        }
        let before = read_capture(&dir, "before.refs")?;
        let switched = read_capture(&dir, "switched.refs")?;
        let advanced = read_capture(&dir, "advanced.refs")?;
        let main_head = read_capture(&dir, "main.HEAD")?;
        let topic_head = read_capture(&dir, "topic.HEAD")?;
        let split = |refs: &str| -> Result<(String, String)> {
            let (main, topic) = refs.split_once('\n').ok_or("expected two stock ref rows")?;
            let main = main_ref_tip(&format!("{main}\n"), format.hash_len() * 2)?.to_owned();
            let topic = topic.strip_prefix("refs/heads/topic ").and_then(|row| row.strip_suffix('\n'))
                .ok_or("expected a stock topic ref row")?;
            Ok((main, topic.to_owned()))
        };
        let (main_tip, old_topic) = split(&before)?;
        let (saved_main, new_topic) = split(&advanced)?;
        if before != switched || main_tip != saved_main || main_tip == old_topic
            || new_topic == old_topic || new_topic == main_tip
            || main_head != stock::PREVIOUS_HEAD || topic_head != "refs/heads/topic\n"
        {
            return Err("expected a HEAD switch followed by only a topic tip change".into());
        }
        let files = [
            ("before.refs", before.as_str()),
            ("switched.refs", switched.as_str()),
            ("advanced.refs", advanced.as_str()),
            ("main.HEAD", main_head.as_str()),
            ("topic.HEAD", topic_head.as_str()),
        ];
        assert_inventory_inputs(&dir, &files)?;
        for (stage, refs_file, head_file, refs, head, branch, expected_tip) in [
            ("before", "before.refs", "main.HEAD", &before, &main_head, "refs/heads/main", &main_tip),
            ("switched", "switched.refs", "topic.HEAD", &switched, &topic_head, "refs/heads/topic", &old_topic),
            ("advanced", "advanced.refs", "topic.HEAD", &advanced, &topic_head, "refs/heads/topic", &new_topic),
        ] {
            let declared = inspect_declared_head(format, refs, Some(head))?;
            let expected_id = ObjectId::parse_for(format, expected_tip).ok_or("invalid stock fixture tip")?;
            if !matches!(declared, DeclaredHead::Symbolic { branch: name, tip }
                if name.as_str() == branch && tip == expected_id)
            {
                return Err(format!("{label}-{stage}: typed HEAD differs from stock").into());
            }
            assert_case(cli, &dir, &format!("{label}-{stage}-head"),
                &[HEAD_COMMAND, label, refs_file, head_file], 0,
                &format!("{HEAD_COMMAND} result=ok input=unverified object=unchecked \
                          head_state=symbolic-declared head={branch} tip={expected_tip}"))?;
        }
        for (stage, previous, head, candidate, moved, unchanged, changed, refs_state, head_state) in [
            ("target-switch", "before.refs", "main.HEAD", "switched.refs", 0, 2, true, "unchanged", "changed"),
            ("topic-advance", "switched.refs", "topic.HEAD", "advanced.refs", 1, 1, false, "changed", "unchanged"),
        ] {
            let case = format!("{label}-{stage}");
            let raw = assert_case(cli, &dir, &case,
                &[COMMAND, "owner/fixture", label, "7", "9",
                  previous, head, candidate, "topic.HEAD"],
                0, &format!(
                    "{COMMAND} result=ok format={label} previous=7 candidate=9 previous_refs=2 \
                     candidate_refs=2 added=0 moved={moved} removed=0 unchanged={unchanged} \
                     head_changed={changed} input=unverified"
                ))?;
            assert_summary(summary, &dir, &case, &raw, &format!(
                "inventory_input=reported inventory_refs={refs_state} inventory_head={head_state} \
                 inventory_format={label} previous_generation=7 candidate_generation=9 previous_refs=2 candidate_refs=2"
            ))?;
        }
        assert_inventory_inputs(&dir, &files)?;
    }
    Ok(())
}

fn main() -> Result<()> {
    let args: Vec<_> = env::args_os().skip(1).collect();
    let (cli, selector, smoke) = match args.as_slice() {
        [cli] => (cli, None, None),
        [cli, selector, summary, root]
            if selector == "--summary-smoke" || selector == "--first-ref-smoke"
                || selector == "--lost-head-smoke" || selector == "--detached-head-smoke"
                || selector == "--branch-changes-smoke" || selector == "--ref-repack-smoke"
                || selector == "--mixed-branches-smoke" || selector == "--head-contrast-smoke" =>
        {
            (cli, selector.to_str(), Some((summary, root)))
        }
        [cli, selector]
            if selector == "--help-only"
                || selector == "--scope-only"
                || selector == "--head-only"
                || selector == "--head-ref-only" =>
        {
            (cli, selector.to_str(), None)
        }
        _ => return Err(
            concat!(
                "usage: mrml-gitd-ref-counts-fixture ABSOLUTE_MRML_GITD_PATH ",
                "[--help-only|--scope-only|--head-only|--head-ref-only]",
                "\n       mrml-gitd-ref-counts-fixture ABSOLUTE_MRML_GITD_PATH ",
                "--summary-smoke ABSOLUTE_SUMMARY EMPTY_ABSOLUTE_DIR\n",
                "       mrml-gitd-ref-counts-fixture ABSOLUTE_MRML_GITD_PATH ",
                "--first-ref-smoke ABSOLUTE_SUMMARY ABSOLUTE_STOCK_CAPTURES\n",
                "       mrml-gitd-ref-counts-fixture ABSOLUTE_MRML_GITD_PATH ",
                "--lost-head-smoke ABSOLUTE_SUMMARY ABSOLUTE_STOCK_CAPTURES\n",
                "       mrml-gitd-ref-counts-fixture ABSOLUTE_MRML_GITD_PATH ",
                "--detached-head-smoke ABSOLUTE_SUMMARY ABSOLUTE_STOCK_CAPTURES\n",
                "       mrml-gitd-ref-counts-fixture ABSOLUTE_MRML_GITD_PATH ",
                "--branch-changes-smoke ABSOLUTE_SUMMARY ABSOLUTE_STOCK_CAPTURES\n",
                "       mrml-gitd-ref-counts-fixture ABSOLUTE_MRML_GITD_PATH ",
                "--ref-repack-smoke ABSOLUTE_SUMMARY ABSOLUTE_STOCK_CAPTURES\n",
                "       mrml-gitd-ref-counts-fixture ABSOLUTE_MRML_GITD_PATH ",
                "--mixed-branches-smoke ABSOLUTE_SUMMARY ABSOLUTE_STOCK_CAPTURES\n",
                "       mrml-gitd-ref-counts-fixture ABSOLUTE_MRML_GITD_PATH ",
                "--head-contrast-smoke ABSOLUTE_SUMMARY ABSOLUTE_STOCK_CAPTURES",
            ).into(),
        ),
    };
    let cli = Path::new(cli);
    if !cli.is_absolute() || cli.file_name().and_then(|name| name.to_str()) != Some("mrml-gitd") {
        return Err("expected the absolute path to the Linux mrml-gitd test binary".into());
    }
    let cli = cli.canonicalize()?;
    if !cli.is_file() {
        return Err("expected a regular Gitd fixture executable".into());
    }
    if let Some((summary, root)) = smoke {
        let summary = Path::new(summary);
        if !summary.is_absolute() || !summary.is_file() {
            return Err("expected the absolute path to the standalone summary binary".into());
        }
        return match selector {
            Some("--first-ref-smoke") => first_ref_to_summary(&cli, summary, Path::new(root)),
            Some("--lost-head-smoke") => lost_head_to_summary(&cli, summary, Path::new(root)),
            Some("--detached-head-smoke") => detached_head_to_summary(&cli, summary, Path::new(root)),
            Some("--branch-changes-smoke") => branch_changes_to_summary(&cli, summary, Path::new(root)),
            Some("--ref-repack-smoke") => ref_repack_to_summary(&cli, summary, Path::new(root)),
            Some("--mixed-branches-smoke") => mixed_branches_to_summary(&cli, summary, Path::new(root)),
            Some("--head-contrast-smoke") => head_contrast_to_summary(&cli, summary, Path::new(root)),
            _ => counts_to_summary(&cli, summary, Path::new(root)),
        };
    }
    let path = env::temp_dir()
        .canonicalize()?
        .join(format!("mrml-gitd-ref-counts-{}", std::process::id()));
    fs::DirBuilder::new().mode(0o700).create(&path)?;
    let scratch = Scratch(path);
    if selector == Some("--help-only") {
        assert_case(
            &cli,
            &scratch.0,
            "offline-help",
            &[COMMAND, "--help"],
            0,
            concat!(
                "usage: mrml-gitd mirror-ref-counts-v1 REPOSITORY FORMAT PREVIOUS CANDIDATE ",
                "PREVIOUS_REFS PREVIOUS_HEAD CANDIDATE_REFS CANDIDATE_HEAD\n",
                "Compare two unverified local inventories for one repository (sha1 or sha256).\n",
                "Each inventory must contain its symbolic HEAD branch. Empty inventories are invalid.\n",
                "Identical ref rows can still yield head_changed=true.\n",
                "This report grants no publication or storage authority. For an authenticated ",
                "selection observation, use mirror-check CONFIG --compare-v1 PREVIOUS CANDIDATE.",
            ),
        )?;
        if fs::read_dir(&scratch.0)?.next().is_some() {
            return Err("Gitd help created unexpected private fixture state".into());
        }
        return Ok(());
    }

    let [sha1, sha256] = stock::inventories();
    if selector == Some("--head-ref-only") {
        let files = [
            ("sha256-new", sha256.candidate.as_str()),
            ("main-head", stock::PREVIOUS_HEAD),
            ("early-head", stock::CANDIDATE_HEAD),
        ];
        for (name, bytes) in files {
            fs::write(scratch.0.join(name), bytes)?;
        }
        assert_inventory_inputs(&scratch.0, &files)?;
        assert_case(
            &cli,
            &scratch.0,
            "sha256-head-ref-membership",
            &[
                COMMAND,
                "--show-ref",
                "refs/heads/early",
                "owner/fixture",
                sha256.format,
                "7",
                "9",
                "sha256-new",
                "main-head",
                "sha256-new",
                "early-head",
            ],
            0,
            concat!(
                "mirror-ref-counts-v1 result=ok format=sha256 previous=7 candidate=9 ",
                "previous_refs=4 candidate_refs=4 added=0 moved=0 removed=0 unchanged=4 ",
                "head_changed=true ref=refs/heads/early previous_has_ref=true ",
                "candidate_has_ref=true input=unverified",
            ),
        )?;
        return assert_inventory_inputs(&scratch.0, &files);
    }
    if selector == Some("--scope-only") {
        let (_, candidate) = sha256.candidate.split_once('\n').ok_or("empty stock inventory")?;
        let files = [
            ("old", sha256.previous.as_str()),
            ("new", candidate),
            ("head", stock::PREVIOUS_HEAD),
        ];
        for (name, bytes) in files {
            fs::write(scratch.0.join(name), bytes)?;
        }
        assert_case(
            &cli,
            &scratch.0,
            "offline-ref-scope",
            &[
                COMMAND, "--show-ref", "refs/tags/new", "owner/fixture", sha256.format,
                "7", "9", "old", "head", "new", "head",
            ],
            0,
            concat!(
                "mirror-ref-counts-v1 result=ok format=sha256 previous=7 candidate=9 ",
                "previous_refs=3 candidate_refs=3 added=1 moved=1 removed=1 unchanged=1 ",
                "head_changed=false ref=refs/tags/new previous_has_ref=false ",
                "candidate_has_ref=true input=unverified",
            ),
        )?;
        for (name, bytes) in files {
            if fs::read(scratch.0.join(name))? != bytes.as_bytes() {
                return Err("Gitd changed a private scope input".into());
            }
        }
        if fs::read_dir(&scratch.0)?.count() != files.len() {
            return Err("Gitd created unexpected private scope state".into());
        }
        return Ok(());
    }
    let files = [
        ("sha1-old", sha1.previous.as_str()),
        ("sha1-new", sha1.candidate.as_str()),
        ("sha256-old", sha256.previous.as_str()),
        ("sha256-new", sha256.candidate.as_str()),
        ("main-head", stock::PREVIOUS_HEAD),
        ("early-head", stock::CANDIDATE_HEAD),
    ];
    for (name, bytes) in files {
        fs::write(scratch.0.join(name), bytes)?;
    }
    let counts = |label: &str,
                  format: &str,
                  [prev, next]: [&str; 2],
                  [old_refs, old_head, new_refs, new_head]: [&str; 4],
                  code,
                  text: &str| {
        assert_case(
            &cli,
            &scratch.0,
            label,
            &[
                COMMAND,
                "owner/fixture",
                format,
                prev,
                next,
                old_refs,
                old_head,
                new_refs,
                new_head,
            ],
            code,
            &format!("{COMMAND} {text} input=unverified"),
        )
    };
    let summary = |format: &str, counts: &str| {
        format!("result=ok format={format} previous=7 candidate=9 {counts}")
    };
    let head_only = |label: &str, format: &str, inventory: &str| {
        counts(
            label,
            format,
            ["7", "9"],
            [inventory, "main-head", inventory, "early-head"],
            0,
            &summary(format, HEAD_ONLY),
        )
    };
    if selector == Some("--head-only") {
        head_only("head-only-change", sha1.format, "sha1-new")?;
        head_only("sha256-head-only-change", sha256.format, "sha256-new")?;
        return assert_inventory_inputs(&scratch.0, &files);
    }

    for (format, previous, candidate) in [
        (sha1.format, "sha1-old", "sha1-new"),
        (sha256.format, "sha256-old", "sha256-new"),
    ] {
        counts(
            &format!("{format}-changed"),
            format,
            ["7", "9"],
            [previous, "main-head", candidate, "early-head"],
            0,
            &summary(format, CHANGED),
        )?;
        counts(
            &format!("{format}-unchanged"),
            format,
            ["7", "9"],
            [previous, "main-head", previous, "main-head"],
            0,
            &summary(format, UNCHANGED),
        )?;
    }
    head_only("head-only-change", sha1.format, "sha1-new")?;
    counts(
        "generation-usage",
        "sha1",
        ["09", "7"],
        ["sha1-old", "main-head", "sha1-new", "early-head"],
        64,
        "result=usage",
    )?;
    counts(
        "invalid-previous",
        "sha1",
        ["7", "9"],
        ["sha256-old", "main-head", "sha1-new", "early-head"],
        2,
        "result=invalid-previous",
    )?;
    counts(
        "invalid-candidate",
        "sha1",
        ["7", "9"],
        ["sha1-old", "main-head", "sha1-old", "early-head"],
        2,
        "result=invalid-candidate",
    )?;
    assert_case(
        &cli,
        &scratch.0,
        "unchanged-probe-usage",
        &["mirror-check", "absent-config", "--probe-v1", "invalid"],
        64,
        "mirror-check-v1 result=usage",
    )?;
    assert_case(
        &cli,
        &scratch.0,
        "unchanged-compare-usage",
        &["mirror-check", "absent-config", "--compare-v1", "8", "7"],
        64,
        "mirror-compare-v1 result=usage",
    )?;
    assert_inventory_inputs(&scratch.0, &files)
}

fn assert_inventory_inputs(root: &Path, files: &[(&str, &str)]) -> Result<()> {
    for &(name, bytes) in files {
        if fs::read(root.join(name))? != bytes.as_bytes() {
            return Err("Gitd changed a private inventory file".into());
        }
    }
    if fs::read_dir(root)?.count() != files.len() {
        return Err("Gitd created unexpected private fixture state".into());
    }
    Ok(())
}
