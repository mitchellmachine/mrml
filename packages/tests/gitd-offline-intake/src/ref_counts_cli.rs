//! Explicit Linux CLI check over the shared stock-derived ref inventories.

#[path = "../../../services/gitd/tests/mirror_ref_count_inputs.rs"]
mod stock;

use std::{
    env, fs,
    os::unix::fs::DirBuilderExt,
    path::{Path, PathBuf},
    process::Command,
};

type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;
const COMMAND: &str = "mirror-ref-counts-v1";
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
) -> Result<()> {
    let output = Command::new(cli)
        .current_dir(root)
        .env_clear()
        .args(args)
        .output()?;
    if output.status.code() != Some(status)
        || !output.stderr.is_empty()
        || output.stdout != format!("{record}\n").as_bytes()
    {
        return Err(format!(
            "{name}: exit {}, expected exit {status}, one exact stdout record and empty stderr",
            output.status
        )
        .into());
    }
    println!("{name} exit={status} {record}");
    Ok(())
}

fn main() -> Result<()> {
    let args: Vec<_> = env::args_os().skip(1).collect();
    let (cli, selector) = match args.as_slice() {
        [cli] => (cli, None),
        [cli, selector]
            if selector == "--help-only"
                || selector == "--scope-only"
                || selector == "--head-only"
                || selector == "--head-ref-only" =>
        {
            (cli, selector.to_str())
        }
        _ => return Err(
            "usage: mrml-gitd-ref-counts-fixture ABSOLUTE_MRML_GITD_PATH [--help-only|--scope-only|--head-only|--head-ref-only]".into(),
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
