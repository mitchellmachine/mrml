use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::io::{BufRead, BufReader, Read, Write};
use std::process::{Command, Stdio};

#[cfg(test)]
mod tests;
mod usage;

use usage::{credits, estimate_columns, report_scenario, token_range, WeeklyCalibration};

const CONFIG: &str = include_str!("../../docs/security-map.tsv");
const TIERS: [&str; 5] = ["Critical", "High", "Medium", "Low", "Very Low"];
const UNKNOWN: &str = "Unmapped";
const HELP: &str = "\
mrml-security-map report REV [OUTPUT.md | --calibrate-weekly] [--strict]
mrml-security-map tokens REV [--scope PATH ...] [--usage INPUT CACHED OUTPUT] [--rates INPUT CACHED OUTPUT]

PATH is an exact tracked Rust path or a repository-relative directory.
Usage counts are measured totals. Cached input is a subset of input.
Provide all three reference rates per million tokens in one unit.
--calibrate-weekly reads five local values from stdin and writes only to stdout.
Run from inside the MRML Git repository.";

type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;
type Tree = BTreeMap<String, Entry>;

#[derive(PartialEq, Eq)]
struct Entry {
    mode: String,
    object: String,
}

#[derive(Clone, Copy, Default)]
struct Count {
    files: u64,
    bytes: u64,
    chars: u64,
    lines: u64,
}

impl Count {
    fn add(&mut self, other: Self) {
        self.files += other.files;
        self.bytes += other.bytes;
        self.chars += other.chars;
        self.lines += other.lines;
    }

    fn blob(bytes: &[u8]) -> Result<Self> {
        let source = std::str::from_utf8(bytes)?;
        let lines = bytes.iter().filter(|&&byte| byte == b'\n').count()
            + usize::from(!bytes.is_empty() && !bytes.ends_with(b"\n"));
        Ok(Self {
            files: 1,
            bytes: bytes.len() as u64,
            chars: source.chars().count() as u64,
            lines: lines as u64,
        })
    }
}

struct Area<'a> {
    tier: &'a str,
    description: &'a str,
}

struct Evidence<'a> {
    kind: &'a str,
    date: &'a str,
    revision: &'a str,
    scope: &'a str,
}

struct Config<'a> {
    basis: &'a str,
    areas: BTreeMap<&'a str, Area<'a>>,
    rules: Vec<(&'a str, &'a str)>,
    evidence: Vec<Evidence<'a>>,
    folders: BTreeMap<&'a str, bool>,
}

fn scope_matches(path: &str, scope: &str) -> bool {
    scope == "."
        || path == scope
        || path
            .strip_prefix(scope)
            .is_some_and(|tail| tail.starts_with('/'))
}

fn full_object_id(id: &str) -> bool {
    matches!(id.len(), 40 | 64) && id.bytes().all(|byte| byte.is_ascii_hexdigit())
}

fn valid_date(date: &str) -> bool {
    let fields: Vec<_> = date.split('-').collect();
    let [year, month, day] = fields.as_slice() else {
        return false;
    };
    if year.len() != 4
        || month.len() != 2
        || day.len() != 2
        || fields
            .iter()
            .any(|field| !field.bytes().all(|byte| byte.is_ascii_digit()))
    {
        return false;
    }
    let year = year.parse::<u32>().unwrap();
    let month = month.parse::<usize>().unwrap();
    let day = day.parse::<u32>().unwrap();
    let leap = year % 4 == 0 && (year % 100 != 0 || year % 400 == 0);
    let days = [
        31,
        28 + u32::from(leap),
        31,
        30,
        31,
        30,
        31,
        31,
        30,
        31,
        30,
        31,
    ];
    year != 0 && (1..=12).contains(&month) && (1..=days[month - 1]).contains(&day)
}

impl<'a> Config<'a> {
    fn parse(source: &'a str) -> Result<Self> {
        let mut config = Self {
            basis: "",
            areas: BTreeMap::new(),
            rules: Vec::new(),
            evidence: Vec::new(),
            folders: BTreeMap::new(),
        };
        let mut prefixes = BTreeSet::new();
        for (line_number, line) in source.lines().enumerate() {
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let fields: Vec<_> = line.split('\t').collect();
            match fields.as_slice() {
                ["basis", revision] if config.basis.is_empty() && full_object_id(revision) => {
                    config.basis = revision;
                }
                ["area", label, tier, description]
                    if *label != UNKNOWN
                        && TIERS.contains(tier)
                        && !config.areas.contains_key(label) =>
                {
                    config.areas.insert(label, Area { tier, description });
                }
                ["path", prefix, label] if !prefix.is_empty() && prefixes.insert(*prefix) => {
                    config.rules.push((prefix, label));
                }
                ["folder", change @ ("+" | "-"), path]
                    if !path.is_empty() && !config.folders.contains_key(path) =>
                {
                    config.folders.insert(path, *change == "+");
                }
                ["evidence", kind @ ("scan" | "review"), date, revision, scope]
                    if valid_date(date) && full_object_id(revision) && !scope.is_empty() =>
                {
                    config.evidence.push(Evidence {
                        kind,
                        date,
                        revision,
                        scope,
                    });
                }
                _ => return Err(format!("invalid security-map.tsv row {}", line_number + 1).into()),
            }
        }
        if config.basis.is_empty()
            || config
                .rules
                .iter()
                .any(|(_, label)| !config.areas.contains_key(label))
        {
            return Err(
                "classification requires a basis revision and declared areas for all path rules"
                    .into(),
            );
        }
        config
            .rules
            .sort_by_key(|(prefix, _)| std::cmp::Reverse(prefix.len()));
        Ok(config)
    }

    fn classify(&self, path: &str) -> &str {
        // Separate standalone test trees from production. Tests compiled inline
        // stay with their enclosing source; dedicated boundary probes can have explicit rules.
        let selected = self
            .rules
            .iter()
            .find(|(prefix, _)| scope_matches(path, prefix));
        if path.split('/').any(|part| part == "tests")
            && selected.is_some()
            && !selected.is_some_and(|(prefix, _)| prefix.split('/').any(|part| part == "tests"))
        {
            return "Test fixtures";
        }
        selected.map_or(UNKNOWN, |(_, label)| label)
    }
}

fn git(args: &[&str]) -> Result<Vec<u8>> {
    let result = Command::new("git").args(args).output()?;
    if !result.status.success() {
        return Err(format!(
            "git {}: {}",
            args[0],
            String::from_utf8_lossy(&result.stderr).trim()
        )
        .into());
    }
    Ok(result.stdout)
}

fn revision(name: &str) -> Result<String> {
    let value = git(&[
        "rev-parse",
        "--verify",
        "--end-of-options",
        &format!("{name}^{{commit}}"),
    ])?;
    Ok(String::from_utf8(value)?.trim().to_owned())
}

fn tree(revision: &str) -> Result<Tree> {
    let output = git(&["ls-tree", "-rz", "--full-tree", revision])?;
    let mut tree = Tree::new();
    for record in output
        .split(|&byte| byte == 0)
        .filter(|record| !record.is_empty())
    {
        let (header, path) = std::str::from_utf8(record)?
            .split_once('\t')
            .ok_or("invalid ls-tree record")?;
        let fields: Vec<_> = header.split(' ').collect();
        let [mode, _, object] = fields.as_slice() else {
            return Err("invalid ls-tree header".into());
        };
        if !full_object_id(object)
            || tree
                .insert(
                    path.to_owned(),
                    Entry {
                        mode: (*mode).to_owned(),
                        object: (*object).to_owned(),
                    },
                )
                .is_some()
        {
            return Err("invalid or duplicate ls-tree entry".into());
        }
    }
    Ok(tree)
}

fn count_blobs<'a>(
    paths: impl IntoIterator<Item = (&'a String, &'a Entry)>,
) -> Result<Vec<(&'a str, Count)>> {
    let mut child = Command::new("git")
        .args(["cat-file", "--batch"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()?;
    let mut input = child.stdin.take().ok_or("missing cat-file stdin")?;
    let mut output = BufReader::new(child.stdout.take().ok_or("missing cat-file stdout")?);
    let result = (|| {
        let mut counts = Vec::new();
        let mut cache = BTreeMap::new();
        for (path, entry) in paths {
            if !matches!(entry.mode.as_str(), "100644" | "100755") {
                return Err(format!("Rust path is not a regular Git blob: {path:?}").into());
            }
            if let Some(&count) = cache.get(&entry.object) {
                counts.push((path.as_str(), count));
                continue;
            }
            writeln!(input, "{}", entry.object)?;
            let mut header = String::new();
            output.read_line(&mut header)?;
            let size = header
                .trim_end()
                .strip_prefix(&format!("{} blob ", entry.object))
                .ok_or("unexpected cat-file header")?
                .parse()?;
            let mut bytes = vec![0; size];
            output.read_exact(&mut bytes)?;
            let mut terminator = [0];
            output.read_exact(&mut terminator)?;
            if terminator != [b'\n'] {
                return Err("invalid cat-file blob terminator".into());
            }
            let count = Count::blob(&bytes).map_err(|error| format!("{path:?}: {error}"))?;
            cache.insert(entry.object.clone(), count);
            counts.push((path.as_str(), count));
        }
        Ok(counts)
    })();
    drop(input);
    drop(output);
    if !child.wait()?.success() && result.is_ok() {
        return Err("git cat-file failed".into());
    }
    result
}

fn literal(text: &str) -> String {
    let escaped = text
        .escape_debug()
        .to_string()
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('|', "&#124;");
    format!("<code>{escaped}</code>")
}

fn freshness(current: &Tree, reviewed: &Tree, scope: &str) -> &'static str {
    let current = current
        .iter()
        .filter(|(path, _)| scope_matches(path, scope));
    let mut reviewed = reviewed
        .iter()
        .filter(|(path, _)| scope_matches(path, scope))
        .peekable();
    if reviewed.peek().is_none() {
        return "Unknown (scope absent at recorded revision)";
    }
    if current.eq(reviewed) {
        "Scope unchanged"
    } else {
        "Stale (scope changed)"
    }
}

fn rust_folders(tree: &Tree) -> BTreeSet<&str> {
    tree.keys()
        .filter(|path| path.ends_with(".rs"))
        .map(|path| {
            path.rsplit_once('/')
                .map_or(".", |(directory, _)| directory)
        })
        .collect()
}

fn folder_changes<'a>(
    config: &'a Config<'a>,
    basis: &'a Tree,
    current: &'a Tree,
) -> Result<Vec<(&'a str, &'static str)>> {
    let previous = rust_folders(basis);
    let current = rust_folders(current);
    let mut expected = previous.clone();
    for (&folder, &added) in &config.folders {
        if added == previous.contains(folder) {
            return Err(format!(
                "folder acknowledgement conflicts with classification baseline: {folder:?}"
            )
            .into());
        }
        if added {
            expected.insert(folder);
        } else {
            expected.remove(folder);
        }
    }
    let mut changes = Vec::new();
    for &folder in current.difference(&expected) {
        changes.push((folder, "New"));
    }
    for &folder in expected.difference(&current) {
        changes.push((folder, "Removed"));
    }
    Ok(changes)
}

fn report(
    config: &Config,
    revision: &str,
    current: &Tree,
    counts: &[(&str, Count)],
    calibration: Option<&WeeklyCalibration>,
) -> Result<(String, bool)> {
    let basis = tree(config.basis)?;
    let mut totals = BTreeMap::<&str, Count>::new();
    let mut full = Count::default();
    let mut unmapped = Vec::new();
    let mut new_paths = Vec::new();
    for &(path, count) in counts {
        let area = config.classify(path);
        totals.entry(area).or_default().add(count);
        full.add(count);
        if area == UNKNOWN {
            unmapped.push(path);
        }
        if !basis.contains_key(path) {
            new_paths.push(path);
        }
    }
    let stamp = String::from_utf8(git(&["show", "-s", "--format=%cI", revision])?)?;
    let mut output = format!("# MRML codebase security impact map\n\n\
        Source revision {revision} (committed {}). Classification path baseline {}.\n\n\
        This inventory measures tracked regular Rust blobs at the selected commit. Physical LOC includes blank lines and comments, with one line for a nonempty final segment without LF. Exact characters are Unicode scalar values from the tracked UTF-8 bytes. Inline tests count with their source. Standalone tests have their own area. Other languages, manifests, docs, submodule contents, untracked files, and build outputs are outside the LOC scope.\n\n\
        Impact tiers describe the worst credible consequence within an area's trust boundary. They are triage judgments about code roles. This report generation runs no security scan or code review.\n\n\
        See [usage, scope and refresh instructions](SECURITY_MAP_USAGE.md).\n\n\
        ",
        stamp.trim(), config.basis);
    output.push_str(&report_scenario(calibration));
    output.push_str("## Impact totals\n\n| Impact | Rust files | Physical LOC | Characters | Bytes | One-read tokens | Purchased credits | Pro 500 weekly pp |\n| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |\n"
    );
    let area_tier = |label: &str| config.areas.get(label).map_or(UNKNOWN, |area| area.tier);
    for tier in TIERS.into_iter().chain([UNKNOWN]) {
        let mut count = Count::default();
        for (&label, &value) in &totals {
            if area_tier(label) == tier {
                count.add(value);
            }
        }
        writeln!(
            output,
            "| {tier} | {} | {} | {} | {} | {} |",
            count.files,
            count.lines,
            count.chars,
            count.bytes,
            estimate_columns(count.chars, calibration)
        )?;
    }
    writeln!(
        output,
        "| **Total** | {} | {} | {} | {} | {} |",
        full.files,
        full.lines,
        full.chars,
        full.bytes,
        estimate_columns(full.chars, calibration)
    )?;
    output.push_str("\n## Trust boundaries\n\n| Impact | Area | Rust files | Physical LOC | One-read tokens | Purchased credits | Pro 500 weekly pp | Impact rationale |\n| --- | --- | ---: | ---: | ---: | ---: | ---: | --- |\n");
    for tier in TIERS.into_iter().chain([UNKNOWN]) {
        for (&label, count) in totals.iter().filter(|(label, _)| area_tier(label) == tier) {
            let reason = config
                .areas
                .get(label)
                .map_or("Requires classification", |area| area.description);
            writeln!(
                output,
                "| {tier} | {label} | {} | {} | {} | {reason} |",
                count.files,
                count.lines,
                estimate_columns(count.chars, calibration)
            )?;
        }
    }
    output.push_str("\n## Completed scan and review evidence\n\n");
    for kind in ["scan", "review"] {
        if let Some(date) = config
            .evidence
            .iter()
            .filter(|entry| entry.kind == kind)
            .map(|entry| entry.date)
            .max()
        {
            writeln!(
                output,
                "Last recorded {kind} completion (scopes below) · {date}\n"
            )?;
        } else {
            writeln!(
                output,
                "Last verified {kind} · Never verified. Coverage · Unknown.\n"
            )?;
        }
    }
    if !config.evidence.is_empty() {
        output.push_str("| Kind | Completion date | Revision | Exact Git scope | Coverage at report revision |\n| --- | --- | --- | --- | --- |\n");
        for evidence in &config.evidence {
            let status = match tree(evidence.revision) {
                Ok(reviewed) => freshness(current, &reviewed, evidence.scope),
                Err(_) => "Unknown (recorded revision unavailable)",
            };
            writeln!(
                output,
                "| {} | {} | {} | {} | {status} |",
                evidence.kind,
                evidence.date,
                evidence.revision,
                literal(evidence.scope)
            )?;
        }
        output.push_str("\nPaths outside recorded scopes have unknown coverage.\n");
    }
    for (title, paths) in [
        ("Unmapped Rust paths", unmapped),
        (
            "Rust paths added since the classification baseline",
            new_paths,
        ),
    ] {
        writeln!(output, "\n## {title}\n")?;
        if paths.is_empty() {
            output.push_str("None.\n");
        }
        for path in paths {
            writeln!(output, "- {}", literal(path))?;
        }
    }
    let changes = folder_changes(config, &basis, current)?;
    writeln!(
        output,
        "\n## Source folders requiring a priority-map update\n"
    )?;
    if changes.is_empty() {
        output.push_str("None.\n");
    }
    for (folder, status) in &changes {
        writeln!(output, "- {status} {}", literal(folder))?;
    }
    let covered = changes.is_empty() && !totals.contains_key(UNKNOWN);
    Ok((output, covered))
}

#[derive(Default)]
struct TokenOptions {
    scopes: Vec<String>,
    usage: Option<[u64; 3]>,
    rates: Option<[f64; 3]>,
}

fn triple<T: std::str::FromStr>(args: &mut impl Iterator<Item = String>) -> Result<[T; 3]> {
    let mut read = || -> Result<T> {
        args.next()
            .ok_or_else(|| "expected three numeric values".into())
            .and_then(|value| {
                value
                    .parse()
                    .map_err(|_| format!("invalid number {value:?}").into())
            })
    };
    Ok([read()?, read()?, read()?])
}

impl TokenOptions {
    fn parse(mut args: impl Iterator<Item = String>) -> Result<Self> {
        let mut options = Self::default();
        while let Some(flag) = args.next() {
            match flag.as_str() {
                "--scope" => {
                    let path = args.next().ok_or("expected repository-relative scope")?;
                    if path.is_empty() {
                        return Err("scope cannot be empty".into());
                    }
                    options.scopes.push(path.trim_end_matches('/').to_owned());
                }
                "--usage" if options.usage.is_none() => options.usage = Some(triple(&mut args)?),
                "--rates" if options.rates.is_none() => options.rates = Some(triple(&mut args)?),
                _ => return Err(format!("unexpected option {flag:?}").into()),
            }
        }
        if options
            .usage
            .is_some_and(|[input, cached, _]| cached > input)
        {
            return Err("cached input cannot exceed total input".into());
        }
        if let Some(rates) = options.rates {
            if options.usage.is_none() || rates.iter().any(|rate| !rate.is_finite() || *rate < 0.0)
            {
                return Err(
                    "rates require measured usage and three finite nonnegative values".into(),
                );
            }
        }
        Ok(options)
    }

    fn matches(&self, path: &str) -> bool {
        self.scopes.is_empty() || self.scopes.iter().any(|scope| scope_matches(path, scope))
    }

    fn usage_report(&self) -> Result<String> {
        let mut output = String::new();
        if let Some([input, cached, generated]) = self.usage {
            let uncached = input - cached;
            writeln!(output, "Measured tokens: {input} input ({uncached} uncached, {cached} cached), {generated} output.")?;
            if let Some(rates) = self.rates {
                let charge = credits([input, cached, generated], rates);
                if !charge.is_finite() {
                    return Err("modeled charge exceeds numeric range".into());
                }
                writeln!(
                    output,
                    "Modeled charge: {charge:.9} in the supplied rate unit (reference estimate)."
                )?;
            }
        }
        Ok(output)
    }
}

fn run() -> Result<()> {
    let mut args = std::env::args().skip(1);
    let mode = args.next().unwrap_or_default();
    if matches!(mode.as_str(), "--help" | "-h") {
        println!("{HELP}");
        return Ok(());
    }
    if !matches!(mode.as_str(), "report" | "tokens") {
        return Err(HELP.into());
    }
    let revision = revision(&args.next().ok_or(HELP)?)?;
    let current = tree(&revision)?;
    let rust = current.iter().filter(|(path, _)| path.ends_with(".rs"));
    if mode == "report" {
        let mut output = None;
        let mut strict = false;
        let mut calibrate = false;
        for arg in args {
            match arg.as_str() {
                "--strict" if !strict => strict = true,
                "--calibrate-weekly" if !calibrate => calibrate = true,
                value if !value.starts_with('-') && output.is_none() => output = Some(arg),
                _ => return Err(HELP.into()),
            }
        }
        if calibrate && output.is_some() {
            return Err("private calibration is available only with standard output".into());
        }
        let calibration = calibrate.then(WeeklyCalibration::from_stdin).transpose()?;
        let (document, covered) = report(
            &Config::parse(CONFIG)?,
            &revision,
            &current,
            &count_blobs(rust)?,
            calibration.as_ref(),
        )?;
        if let Some(path) = output {
            std::fs::write(path, document)?;
        } else {
            print!("{document}");
        }
        if strict && !covered {
            return Err(
                "Rust paths or source folders need a priority-map update; see the rendered report"
                    .into(),
            );
        }
    } else {
        let options = TokenOptions::parse(args)?;
        for scope in &options.scopes {
            if !rust.clone().any(|(path, _)| scope_matches(path, scope)) {
                return Err(format!("scope selects no tracked Rust paths: {scope:?}").into());
            }
        }
        let usage = options.usage_report()?;
        let mut count = Count::default();
        for (_, blob) in count_blobs(rust.filter(|(path, _)| options.matches(path)))? {
            count.add(blob);
        }
        println!("Revision: {revision}");
        println!(
            "Selected Rust: {} files, {} physical LOC, {} Unicode scalar values, {} bytes.",
            count.files, count.lines, count.chars, count.bytes
        );
        let range = token_range(count.chars);
        println!("Heuristic source text size: {}–{} tokens (ceil(characters / 5) to ceil(characters / 2)).",
            range.start(), range.end());
        print!("{usage}");
    }
    Ok(())
}

fn main() {
    if let Err(error) = run() {
        eprintln!("mrml-security-map: {error}");
        std::process::exit(1);
    }
}
