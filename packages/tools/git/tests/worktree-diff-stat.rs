//! Compile with rustc and pass absolute stock Git, MRML Git and new scratch paths.
use std::{
    env, fs,
    path::Path,
    process::{Command, Output},
};

fn run(exe: &Path, cwd: &Path, scope: &Path, args: &[&str]) -> Output {
    command(exe, cwd, scope, args).output().unwrap()
}

fn command(exe: &Path, cwd: &Path, scope: &Path, args: &[&str]) -> Command {
    assert!(cwd.canonicalize().unwrap().starts_with(scope.canonicalize().unwrap()));
    let mut command = Command::new(exe);
    command
        .args(args)
        .current_dir(cwd)
        .env_clear()
        .envs(env::vars_os().filter(|(name, _)| {
            matches!(
                name.to_str(),
                Some("SystemRoot" | "WINDIR" | "TEMP" | "TMP")
            )
        }))
        .env("PATH", scope.join("empty-path"))
        .env("HOME", scope)
        .env("USERPROFILE", scope)
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_ATTR_NOSYSTEM", "1")
        .env("GIT_CONFIG_GLOBAL", scope.join("missing-config"))
        .env("GIT_OPTIONAL_LOCKS", "0");
    command
}

fn checked(result: Output) -> Vec<u8> {
    assert!(
        result.status.success(),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
    result.stdout
}

fn staged_raw_fixture(stock: &Path, native: &Path, root: &Path, format: &str) {
    let primary = root.join("primary");
    let linked = root.join("linked checkout");
    let git = |cwd: &Path, args: &[&str]| checked(run(stock, cwd, root, args));
    fs::create_dir(&primary).unwrap();
    git(&primary, &["init", "-b", "main", &format!("--object-format={format}")]);
    for (key, value) in [
        ("user.name", "Fixture"), ("user.email", "fixture@example.invalid"),
        ("core.autocrlf", "false"), ("core.quotePath", "true"),
    ] {
        git(&primary, &["config", "--local", "--no-includes", key, value]);
    }
    for (path, contents) in [
        ("review/café old.txt", "rename content\n"), ("review/delete.txt", "old content\n"),
        ("review/modify.txt", "before\n"), ("review/mode.txt", "same\n"),
    ] {
        let path = primary.join(path);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, contents).unwrap();
    }
    git(&primary, &["add", "."]);
    git(&primary, &["commit", "-m", "raw base"]);
    git(&primary, &["worktree", "add", "--detach", linked.to_str().unwrap()]);
    let marker = fs::read_to_string(linked.join(".git")).unwrap();
    let admin = Path::new(marker.trim().strip_prefix("gitdir: ").unwrap());
    let oid = |cwd: &Path, revision| {
        let object = String::from_utf8(git(cwd, &["rev-parse", revision])).unwrap();
        object.trim().to_owned()
    };
    let zero = "0".repeat(if format == "sha1" { 40 } else { 64 });
    let deleted = oid(&primary, "HEAD:review/delete.txt");
    let before_edit = oid(&primary, "HEAD:review/modify.txt");
    let mode = oid(&primary, "HEAD:review/mode.txt");
    let renamed = oid(&primary, "HEAD:review/café old.txt");
    let mut comparisons = 0;
    let mut refusals = 0;

    for (cwd, index, content) in [
        (&primary, primary.join(".git/index"), "primary staged\n"),
        (&linked, admin.join("index"), "linked staged\n"),
    ] {
        let dir = cwd.join("review");
        fs::rename(dir.join("café old.txt"), dir.join("déplacé new.txt")).unwrap();
        fs::remove_file(dir.join("delete.txt")).unwrap();
        fs::write(dir.join("add.txt"), content).unwrap();
        fs::write(dir.join("modify.txt"), content).unwrap();
        git(cwd, &["add", "-A"]);
        git(cwd, &["update-index", "--chmod=+x", "--", "review/mode.txt", "review/déplacé new.txt"]);
        fs::write(dir.join("modify.txt"), "unstaged change\n").unwrap();
        let added = oid(cwd, ":review/add.txt");
        let edited = oid(cwd, ":review/modify.txt");
        let protected = [
            primary.join(".git/index"), admin.join("index"), linked.join(".git"),
            primary.join(".git/config"), primary.join(".git/HEAD"), admin.join("HEAD"),
            primary.join(".git/refs/heads/main"), dir.join("modify.txt"),
        ];
        let snapshots = protected.clone().map(|path| fs::read(path).unwrap());
        let mut compare = |at: &Path, args: &[&str], want: &[u8]| {
            let oracle_index = root.join("temp/raw-oracle-index");
            fs::copy(&index, &oracle_index).unwrap();
            let expected = command(stock, at, root, args).env("GIT_INDEX_FILE", oracle_index).output().unwrap();
            let result = run(native, at, root, args);
            assert!(expected.status.success(), "{format} {args:?}: {expected:?}");
            assert_eq!(expected.stdout, want, "{format} stock {args:?}");
            assert_eq!(result.status, expected.status, "{format} {args:?}: {result:?}");
            assert_eq!(result.stdout, expected.stdout, "{format} {args:?}");
            assert_eq!(result.stderr, expected.stderr, "{format} {args:?}");
            comparisons += 1;
        };
        let text = format!(
            ":000000 100644 {zero} {added} A\treview/add.txt\n\
             :100644 000000 {renamed} {zero} D\t\"review/caf\\303\\251 old.txt\"\n\
             :100644 000000 {deleted} {zero} D\treview/delete.txt\n\
             :000000 100755 {zero} {renamed} A\t\"review/d\\303\\251plac\\303\\251 new.txt\"\n\
             :100644 100755 {mode} {mode} M\treview/mode.txt\n\
             :100644 100644 {before_edit} {edited} M\treview/modify.txt\n");
        compare(cwd, &["diff", "--cached", "--raw", "--no-abbrev", "--no-renames"], text.as_bytes());
        let nul = format!(
            ":000000 100644 {zero} {added} A\0review/add.txt\0\
             :100644 000000 {renamed} {zero} D\0review/café old.txt\0\
             :100644 000000 {deleted} {zero} D\0review/delete.txt\0\
             :000000 100755 {zero} {renamed} A\0review/déplacé new.txt\0\
             :100644 100755 {mode} {mode} M\0review/mode.txt\0\
             :100644 100644 {before_edit} {edited} M\0review/modify.txt\0");
        compare(&dir, &["diff", "--raw", "--staged", "--no-abbrev", "--no-renames", "-z", "--", "."], nul.as_bytes());
        let deletion = format!(":100644 000000 {renamed} {zero} D\0review/café old.txt\0");
        let creation = format!(":000000 100755 {zero} {renamed} A\0review/déplacé new.txt\0");
        compare(&dir, &["diff", "--cached", "--raw", "--no-abbrev", "--no-renames", "-z", "--", "café old.txt"], deletion.as_bytes());
        compare(&dir, &["diff", "--cached", "--raw", "--no-abbrev", "--no-renames", "-z", "--", "déplacé new.txt"], creation.as_bytes());
        compare(cwd, &["diff", "--cached", "--raw", "--no-abbrev", "--no-renames", "-z", "--", "review/café old.txt", "review/déplacé new.txt"],
            format!("{deletion}{creation}").as_bytes());
        compare(&dir, &["diff", "--cached", "--raw", "--no-abbrev", "--no-renames", "--", "modify.txt"],
            format!(":100644 100644 {before_edit} {edited} M\treview/modify.txt\n").as_bytes());
        compare(&dir, &["diff", "--cached", "--raw", "--no-abbrev", "--no-renames", "-z", "--", "unchanged.txt"], b"");

        let mut refuse = |args: &[&str]| {
            let result = run(native, &dir, root, args);
            assert!(!result.status.success() && result.stdout.is_empty(), "{format} {args:?}: {result:?}");
            refusals += 1;
        };
        for args in [
            &["diff", "--cached", "--raw"][..],
            &["diff", "--raw", "--no-abbrev"][..],
            &["diff", "--cached", "--raw", "--no-abbrev"][..],
            &["diff", "--cached", "--raw", "--no-abbrev", "--find-renames=100%"][..],
            &["diff", "--cached", "--raw", "--no-abbrev", "--find-renames=50%"][..],
            &["diff", "--cached", "--raw", "--no-abbrev", "--find-copies"][..],
            &["diff", "--cached", "--raw", "--no-abbrev", "--abbrev=7"][..],
            &["diff", "--cached", "--raw", "--no-abbrev", "--name-status"][..],
            &["diff", "--cached", "--raw", "--no-abbrev", "--no-renames", "--", ":(glob)*"][..],
            &["diff", "--cached", "--raw", "--no-abbrev", "--no-renames", "--", "../review/modify.txt"][..],
        ] {
            refuse(args);
        }
        assert_eq!(protected.clone().map(|path| fs::read(path).unwrap()), snapshots);
        let gitlink = format!("160000,{},review/submodule", oid(cwd, "HEAD"));
        git(cwd, &["update-index", "--add", "--cacheinfo", &gitlink]);
        let unsupported_index = fs::read(&index).unwrap();
        refuse(&["diff", "--cached", "--raw", "--no-abbrev", "--no-renames", "-z"]);
        assert_eq!(fs::read(&index).unwrap(), unsupported_index);
        let prior = if cwd == &primary { &snapshots[0] } else { &snapshots[1] };
        fs::write(&index, prior).unwrap();
        assert_eq!(protected.map(|path| fs::read(path).unwrap()), snapshots);
        assert!(!index.with_extension("lock").exists());
    }
    println!("PASS {format}: {comparisons} exact staged raw comparisons and {refusals} empty-output refusals");
}
fn main() {
    let args: Vec<_> = env::args_os().skip(1).collect();
    let staged_raw = args.get(3).is_some_and(|arg| arg == "--staged-raw");
    let cached = args.get(3).is_some_and(|arg| arg == "--cached");
    let detail = args.get(3).is_some_and(|arg| arg == "--linked-detail");
    let cached_detail = args.get(3).is_some_and(|arg| arg == "--cached-detail");
    let head_detail = args.get(3).is_some_and(|arg| arg == "--head-detail");
    let path_detail = args.get(3).is_some_and(|arg| arg == "--path-detail");
    assert_eq!(
        args.len(),
        if staged_raw || cached || detail || cached_detail || head_detail || path_detail {
            4
        } else {
            3
        }
    );
    let [stock, native, root] = [&args[0], &args[1], &args[2]].map(Path::new);
    assert!(stock.is_absolute() && native.is_absolute() && root.is_absolute());
    fs::create_dir(root).unwrap();
    for format in ["sha1", "sha256"] {
        if staged_raw {
            let scope = root.join(format);
            fs::create_dir_all(scope.join("temp")).unwrap();
            staged_raw_fixture(stock, native, &scope, format);
            continue;
        }
        if path_detail {
            linked_path_detail_fixture(stock, native, root, format);
            continue;
        }
        if cached_detail || head_detail {
            linked_base_detail_fixture(stock, native, root, format, head_detail);
            continue;
        }
        if detail {
            linked_detail_fixture(stock, native, root, format);
            continue;
        }
        if cached {
            cached_fixture(stock, native, root, format);
            continue;
        }
        let repo = root.join(format);
        fs::create_dir(&repo).unwrap();
        let git = |args: &[&str]| checked(run(stock, &repo, root, args));
        git(&["init", "-b", "main", &format!("--object-format={format}")]);
        git(&["config", "user.name", "Fixture"]);
        git(&["config", "user.email", "fixture@example.invalid"]);
        git(&["config", "core.autocrlf", "false"]);
        for (path, bytes) in [
            (".gitattributes", &b"*.sh text eol=lf\n"[..]),
            ("edited.txt", &b"alpha\nbeta\n"[..]),
            ("removed.txt", &b"delete me\n"[..]),
            ("image.bin", &b"\x00x"[..]),
            ("empty.txt", &b""[..]),
            ("source dir/script.sh", &b"line one\nline two\n"[..]),
        ] {
            let file = repo.join(path);
            fs::create_dir_all(file.parent().unwrap()).unwrap();
            fs::write(file, bytes).unwrap();
        }
        git(&["add", "."]);
        git(&["commit", "-m", "base"]);
        fs::write(repo.join("staged-only.txt"), b"left staged\n").unwrap();
        git(&["add", "staged-only.txt"]);
        let linked = root.join(format!("{format} linked"));
        git(&["worktree", "add", "--detach", linked.to_str().unwrap()]);
        let compare = |cwd: &Path, args: &[&str]| {
            let expected = checked(run(stock, cwd, root, args));
            let actual = checked(run(native, cwd, root, args));
            assert_eq!(
                String::from_utf8(actual).unwrap(),
                String::from_utf8(expected).unwrap(),
                "{format} {} {args:?}",
                cwd.display()
            );
        };
        compare(&repo, &["diff", "--stat"]);
        compare(&linked, &["diff", "--stat"]);
        let index = fs::read(repo.join(".git/index")).unwrap();
        let linked_admin = fs::read_to_string(linked.join(".git")).unwrap();
        let linked_index =
            Path::new(linked_admin.trim().strip_prefix("gitdir: ").unwrap()).join("index");
        let sibling_index = fs::read(&linked_index).unwrap();
        fs::write(linked.join("edited.txt"), b"alpha\nchanged\nadded\n").unwrap();
        fs::remove_file(linked.join("removed.txt")).unwrap();
        fs::remove_file(linked.join("empty.txt")).unwrap();
        fs::write(linked.join("image.bin"), b"\0abcd").unwrap();
        fs::write(
            linked.join("source dir/script.sh"),
            b"line one\r\nnew line\r\n",
        )
        .unwrap();
        fs::write(linked.join("untracked.txt"), b"ignored by diff").unwrap();
        compare(&linked, &["diff", "--stat"]);
        compare(&linked, &["diff", "--stat", "--", "source dir"]);
        compare(&linked, &["diff", "--stat", "--", "."]);
        compare(&linked.join("source dir"), &["diff", "--stat"]);
        compare(
            &linked,
            &["diff", "--stat", "--", "edited.txt", "edited.txt"],
        );
        compare(&linked, &["diff", "--stat", "--", "image.bin"]);
        compare(&linked, &["diff", "--stat", "--", "empty.txt"]);
        compare(&linked, &["diff", "--stat", "--", "missing.txt"]);
        compare(
            &linked.join("source dir"),
            &["diff", "--stat", "--", "script.sh"],
        );
        compare(&repo, &["diff", "--stat"]);
        assert_eq!(fs::read(&linked_index).unwrap(), sibling_index);
        assert_eq!(fs::read(repo.join(".git/index")).unwrap(), index);
        assert!(!repo.join(".git/index.lock").exists());
        assert!(!linked_index.with_extension("lock").exists());

        git(&["config", "core.autocrlf", "true"]);
        fs::write(linked.join("edited.txt"), b"alpha\r\nbeta\r\n").unwrap();
        compare(&linked, &["diff", "--stat", "--", "edited.txt"]);
        fs::write(linked.join("edited.txt"), b"alpha\r\nupdated\r\n").unwrap();
        compare(&linked, &["diff", "--stat", "--", "edited.txt"]);

        let reject = |args: &[&str]| {
            let result = run(native, &linked, root, args);
            assert!(
                !result.status.success() && result.stdout.is_empty(),
                "{format} {args:?}"
            );
        };
        reject(&["diff", "--stat", "--", "*.txt"]);
        reject(&["diff", "--stat=40"]);
        reject(&["diff", "--stat", "--", "../outside"]);
        reject(&["diff", "--stat", "HEAD"]);
        fs::write(linked.join("edited.txt"), "many\n".repeat(100)).unwrap();
        reject(&["diff", "--stat"]); // Graph width is outside the bounded profile.
        fs::write(linked.join("edited.txt"), b"alpha\nchanged\n").unwrap();
        fs::write(linked.join(".gitattributes"), b"*.txt filter=outside\n").unwrap();
        reject(&["diff", "--stat"]);
        assert_eq!(fs::read(&linked_index).unwrap(), sibling_index);
        assert_eq!(fs::read(repo.join(".git/index")).unwrap(), index);
        println!(
            "PASS {format}: clean, linked, text, binary, deleted, relative paths and refusals"
        );
    }
}

fn linked_detail_fixture(stock: &Path, native: &Path, root: &Path, format: &str) {
    let repo = root.join(format);
    fs::create_dir(&repo).unwrap();
    let git = |cwd: &Path, args: &[&str]| checked(run(stock, cwd, root, args));
    git(
        &repo,
        &["init", "-b", "main", &format!("--object-format={format}")],
    );
    git(&repo, &["config", "user.name", "Fixture"]);
    git(&repo, &["config", "user.email", "fixture@example.invalid"]);
    git(&repo, &["config", "core.autocrlf", "false"]);
    fs::write(repo.join("tracked file.txt"), b"committed\n").unwrap();
    git(&repo, &["add", "."]);
    git(&repo, &["commit", "-m", "base"]);
    let linked = root.join(format!("{format} linked detail"));
    git(
        &repo,
        &["worktree", "add", "--detach", linked.to_str().unwrap()],
    );
    assert!(git(&linked, &["diff"]).is_empty());
    assert!(checked(run(native, &linked, root, &["diff"])).is_empty());

    let tracked = linked.join("tracked file.txt");
    fs::write(&tracked, b"staged\n").unwrap();
    git(&linked, &["add", "."]);
    fs::write(&tracked, b"working\n").unwrap();
    fs::write(linked.join("untracked.txt"), b"untracked\n").unwrap();
    let marker = fs::read_to_string(linked.join(".git")).unwrap();
    let admin = Path::new(marker.trim().strip_prefix("gitdir: ").unwrap());
    let index = fs::read(admin.join("index")).unwrap();
    let head = fs::read(admin.join("HEAD")).unwrap();
    let primary = fs::read(repo.join(".git/index")).unwrap();

    // Compare the actual edit and path; the host renders MRML's own diff format.
    let project = |bytes: Vec<u8>| {
        let text = String::from_utf8(bytes).unwrap();
        assert!(text.contains("a/tracked file.txt"));
        assert!(text.contains("b/tracked file.txt"));
        assert!(!text.contains("untracked.txt"));
        let mut edits: Vec<_> = text
            .lines()
            .filter(|line| {
                line.starts_with(['+', '-']) && !line.starts_with("+++") && !line.starts_with("---")
            })
            .map(str::to_owned)
            .collect();
        edits.sort();
        edits
    };
    assert_eq!(
        checked(run(native, &linked, root, &["diff", "--stat"])),
        git(&linked, &["diff", "--stat"]),
    );
    let expected = project(git(&linked, &["diff"]));
    assert_eq!(expected, ["+working", "-staged"]);
    assert_eq!(
        project(checked(run(native, &linked, root, &["diff"]))),
        expected
    );

    fs::write(linked.join(".gitattributes"), b"*.txt filter=outside\n").unwrap();
    let refusal = run(native, &linked, root, &["diff"]);
    assert!(!refusal.status.success() && refusal.stdout.is_empty());
    assert_eq!(fs::read(admin.join("HEAD")).unwrap(), head);
    assert_eq!(fs::read(admin.join("index")).unwrap(), index);
    assert!(!admin.join("index.lock").exists());
    assert_eq!(fs::read(repo.join(".git/index")).unwrap(), primary);
    assert_eq!(fs::read(&tracked).unwrap(), b"working\n");
    assert_eq!(
        fs::read(repo.join("tracked file.txt")).unwrap(),
        b"committed\n"
    );
    println!("PASS {format}: literal linked diff, private index, edits against stock, refusal");
}

fn linked_path_detail_fixture(stock: &Path, native: &Path, root: &Path, format: &str) {
    let repo = root.join(format);
    fs::create_dir(&repo).unwrap();
    let git = |cwd: &Path, args: &[&str]| checked(run(stock, cwd, root, args));
    git(
        &repo,
        &["init", "-b", "main", &format!("--object-format={format}")],
    );
    git(&repo, &["config", "user.name", "Fixture"]);
    git(&repo, &["config", "user.email", "fixture@example.invalid"]);
    git(&repo, &["config", "core.autocrlf", "false"]);
    let directory = "source dir";
    let file = "tracked file.txt";
    let selected = "source dir/tracked file.txt";
    let sibling = "source dir/sibling.txt";
    fs::create_dir(repo.join(directory)).unwrap();
    fs::write(repo.join(selected), b"selected base\n").unwrap();
    fs::write(repo.join(sibling), b"sibling base\n").unwrap();
    fs::write(root.join("outside.txt"), b"outside fixture\n").unwrap();
    git(&repo, &["add", "."]);
    git(&repo, &["commit", "-m", "base"]);
    let linked = root.join(format!("{format} linked paths"));
    git(
        &repo,
        &["worktree", "add", "--detach", linked.to_str().unwrap()],
    );
    fs::write(linked.join(selected), b"selected index\n").unwrap();
    fs::write(linked.join(sibling), b"sibling index\n").unwrap();
    git(&linked, &["add", "."]);
    fs::write(linked.join(selected), b"selected working\n").unwrap();
    fs::write(linked.join(sibling), b"sibling working\n").unwrap();
    let marker = fs::read_to_string(linked.join(".git")).unwrap();
    let admin = Path::new(marker.trim().strip_prefix("gitdir: ").unwrap());
    let protected = [
        admin.join("HEAD"),
        admin.join("index"),
        repo.join(".git/index"),
        linked.join(selected),
        linked.join(sibling),
        repo.join(selected),
        repo.join(sibling),
        root.join("outside.txt"),
    ];
    let before = protected.clone().map(|path| fs::read(path).unwrap());

    for (prefix, edits) in [
        (&["diff"][..], ["+selected working", "-selected index"]),
        (&["diff", "--cached"], ["+selected index", "-selected base"]),
        (&["diff", "--staged"], ["+selected index", "-selected base"]),
        (&["diff", "HEAD"], ["+selected working", "-selected base"]),
    ] {
        let project = |bytes: Vec<u8>| {
            let text = String::from_utf8(bytes).unwrap();
            assert!(text.contains("a/source dir/tracked file.txt"));
            assert!(text.contains("b/source dir/tracked file.txt"));
            assert!(!text.contains("sibling"));
            let mut edits: Vec<_> = text
                .lines()
                .filter(|line| {
                    line.starts_with(['+', '-'])
                        && !line.starts_with("+++")
                        && !line.starts_with("---")
                })
                .map(str::to_owned)
                .collect();
            edits.sort();
            edits
        };
        for (cwd, path) in [(&linked, selected), (&linked.join(directory), file)] {
            let args = [prefix, &["--", path]].concat();
            assert_eq!(project(git(cwd, &args)), edits);
            assert_eq!(project(checked(run(native, cwd, root, &args))), edits);
        }
        let no_match = [prefix, &["--", "missing.txt"]].concat();
        assert!(git(&linked, &no_match).is_empty());
        assert!(checked(run(native, &linked, root, &no_match)).is_empty());

        for glob in ["source dir/*.txt", ":(glob)source dir/*.txt"] {
            let args = [prefix, &["--", glob]].concat();
            let stock = String::from_utf8(git(&linked, &args)).unwrap();
            assert!(stock.contains("tracked file.txt") && stock.contains("sibling.txt"));
            let native = run(native, &linked, root, &args);
            assert!(!native.status.success() && native.stdout.is_empty());
        }
        let outside = [prefix, &["--", "../outside.txt"]].concat();
        for exe in [stock, native] {
            let result = run(exe, &linked, root, &outside);
            assert!(!result.status.success() && result.stdout.is_empty());
        }
    }
    assert_eq!(protected.map(|path| fs::read(path).unwrap()), before);
    assert!(!admin.join("index.lock").exists());
    assert!(!repo.join(".git/index.lock").exists());
    println!("PASS {format}: literal linked working, staged and HEAD path selection and refusals");
}

fn linked_base_detail_fixture(
    stock: &Path,
    native: &Path,
    root: &Path,
    format: &str,
    head_detail: bool,
) {
    let repo = root.join(format);
    fs::create_dir(&repo).unwrap();
    let git = |cwd: &Path, args: &[&str]| checked(run(stock, cwd, root, args));
    git(
        &repo,
        &["init", "-b", "main", &format!("--object-format={format}")],
    );
    git(&repo, &["config", "user.name", "Fixture"]);
    git(&repo, &["config", "user.email", "fixture@example.invalid"]);
    git(&repo, &["config", "core.autocrlf", "false"]);
    let name = "tracked file.txt";
    let primary = repo.join(name);
    fs::write(&primary, b"linked HEAD\n").unwrap();
    git(&repo, &["add", "."]);
    git(&repo, &["commit", "-m", "shared base"]);
    let linked = root.join(format!("{format} linked cached"));
    git(
        &repo,
        &["worktree", "add", "--detach", linked.to_str().unwrap()],
    );

    // Give the main checkout unrelated HEAD, index and working bytes.
    fs::write(&primary, b"main HEAD\n").unwrap();
    git(&repo, &["commit", "-am", "main diverges"]);
    fs::write(&primary, b"main index\n").unwrap();
    git(&repo, &["add", "."]);
    fs::write(&primary, b"main working\n").unwrap();
    let marker = fs::read_to_string(linked.join(".git")).unwrap();
    let admin = Path::new(marker.trim().strip_prefix("gitdir: ").unwrap());
    let tracked = linked.join(name);

    let compare = |expected: &[&str]| {
        let index = fs::read(admin.join("index")).unwrap();
        let main_index = fs::read(repo.join(".git/index")).unwrap();
        let head = fs::read(admin.join("HEAD")).unwrap();
        let working = fs::read(&tracked).ok();
        let project = |bytes: Vec<u8>| {
            let text = String::from_utf8(bytes).unwrap();
            if !expected.is_empty() {
                assert!(text.contains("a/tracked file.txt"));
                assert!(text.contains("b/tracked file.txt"));
                if expected == ["-linked HEAD"] {
                    assert!(text.contains("deleted file mode 100644"));
                    assert!(text.contains("+++ /dev/null"));
                }
            } else {
                assert!(text.is_empty());
            }
            let mut edits: Vec<_> = text
                .lines()
                .filter(|line| {
                    line.starts_with(['+', '-'])
                        && !line.starts_with("+++")
                        && !line.starts_with("---")
                })
                .map(str::to_owned)
                .collect();
            edits.sort();
            edits
        };
        let selector = if head_detail { "HEAD" } else { "--cached" };
        let args = ["diff", selector];
        assert_eq!(project(git(&linked, &args)), expected);
        assert_eq!(
            project(checked(run(native, &linked, root, &args))),
            expected
        );
        for unsupported in [
            &["diff", selector, "--binary"][..],
            &["diff", selector, "HEAD^"],
            &["diff", selector, "--", "*.txt"],
        ] {
            let refused = run(native, &linked, root, unsupported);
            assert!(!refused.status.success() && refused.stdout.is_empty());
        }
        assert_eq!(fs::read(admin.join("index")).unwrap(), index);
        assert_eq!(fs::read(admin.join("HEAD")).unwrap(), head);
        assert_eq!(fs::read(&tracked).ok(), working);
        assert_eq!(fs::read(repo.join(".git/index")).unwrap(), main_index);
        assert_eq!(fs::read(&primary).unwrap(), b"main working\n");
        assert!(!admin.join("index.lock").exists());
        assert!(!repo.join(".git/index.lock").exists());
    };

    fs::write(&tracked, b"only unstaged\n").unwrap();
    compare(if head_detail {
        &["+only unstaged", "-linked HEAD"]
    } else {
        &[]
    });
    fs::write(&tracked, b"linked index\n").unwrap();
    git(&linked, &["add", "."]);
    compare(&["+linked index", "-linked HEAD"]);
    fs::write(&tracked, b"mixed, unstaged bytes\n").unwrap();
    compare(if head_detail {
        &["+mixed, unstaged bytes", "-linked HEAD"]
    } else {
        &["+linked index", "-linked HEAD"]
    });
    if head_detail {
        fs::write(&tracked, b"linked HEAD\n").unwrap();
        compare(&[]);
        fs::remove_file(&tracked).unwrap();
        compare(&["-linked HEAD"]);
        git(&linked, &["add", "-u"]);
        // A staged deletion removes the path even when an untracked copy exists.
        fs::write(&tracked, b"untracked replacement\n").unwrap();
        compare(&["-linked HEAD"]);
    }
    println!(
        "PASS {format}: linked detail ({})",
        if head_detail {
            "HEAD, including cancellation and deletions"
        } else {
            "cached"
        }
    );
}

fn cached_fixture(stock: &Path, native: &Path, root: &Path, format: &str) {
    let repo = root.join(format);
    fs::create_dir(&repo).unwrap();
    let git = |cwd: &Path, args: &[&str]| checked(run(stock, cwd, root, args));
    let compare = |cwd: &Path, flags: &[&str]| {
        let expected = git(cwd, flags);
        let actual = checked(run(native, cwd, root, flags));
        assert_eq!(
            String::from_utf8(actual).unwrap(),
            String::from_utf8(expected).unwrap(),
            "{format} {} {flags:?}",
            cwd.display()
        );
    };
    let cached = ["diff", "--cached", "--stat"];
    git(
        &repo,
        &["init", "-b", "main", &format!("--object-format={format}")],
    );
    git(&repo, &["config", "user.name", "Fixture"]);
    git(&repo, &["config", "user.email", "fixture@example.invalid"]);
    git(&repo, &["config", "core.autocrlf", "false"]);
    compare(&repo, &cached); // Unborn, no index.
    fs::create_dir(repo.join("source dir")).unwrap();
    for (path, bytes) in [
        ("source dir/changed.txt", &b"old\n"[..]),
        ("removed.txt", &b"remove\n"[..]),
        ("mode.txt", &b"same\n"[..]),
        ("binary.bin", &b"\0old"[..]),
    ] {
        fs::write(repo.join(path), bytes).unwrap();
    }
    git(&repo, &["add", "."]);
    compare(&repo, &cached); // Unborn, populated index.
    git(&repo, &["commit", "-m", "base"]);
    git(&repo, &["pack-refs", "--all"]);
    compare(&repo, &cached); // Attached, packed HEAD.

    let linked = root.join(format!("{format} detached"));
    git(
        &repo,
        &["worktree", "add", "--detach", linked.to_str().unwrap()],
    );
    let marker = fs::read_to_string(linked.join(".git")).unwrap();
    let admin = Path::new(marker.trim().strip_prefix("gitdir: ").unwrap());
    let head_before = fs::read(admin.join("HEAD")).unwrap();
    let primary = fs::read(repo.join(".git/index")).unwrap();

    fs::write(linked.join("source dir/changed.txt"), b"staged\nextra\n").unwrap();
    fs::write(linked.join("binary.bin"), b"\0longer").unwrap();
    git(&linked, &["add", "."]);
    git(&linked, &["update-index", "--chmod=+x", "mode.txt"]);
    fs::write(linked.join("source dir/changed.txt"), b"unstaged\n").unwrap();
    let index = fs::read(admin.join("index")).unwrap();
    compare(&linked, &cached);
    compare(&linked, &["diff", "--stat", "--cached", "--", "binary.bin"]);
    compare(&linked, &["diff", "--staged", "--stat", "--", "mode.txt"]);
    compare(
        &linked.join("source dir"),
        &["diff", "--cached", "--stat", "--", "."],
    );
    assert_eq!(fs::read(admin.join("index")).unwrap(), index);
    assert_eq!(
        fs::read(linked.join("source dir/changed.txt")).unwrap(),
        b"unstaged\n"
    );
    assert!(!admin.join("index.lock").exists());

    git(&linked, &["rm", "removed.txt"]);
    compare(&linked, &cached); // Deletion with modifications.
    fs::write(linked.join("added.txt"), b"add\n").unwrap();
    git(&linked, &["add", "added.txt"]);
    compare(&linked, &["diff", "--cached", "--stat", "--", "added.txt"]);
    compare(
        &linked,
        &["diff", "--cached", "--stat", "--", "removed.txt"],
    );

    let reject = |args: &[&str]| {
        let output = run(native, &linked, root, args);
        assert!(
            !output.status.success() && output.stdout.is_empty(),
            "{format} {args:?}"
        );
    };
    reject(&cached); // Mixed add/delete can require rename detection.
    reject(&["diff", "--cached", "--stat=25"]);
    reject(&["diff", "--cached", "--stat", "HEAD^"]);
    reject(&["diff", "--cached", "--stat", "--", "*.txt"]);
    fs::write(linked.join("added.txt"), "many\n".repeat(100)).unwrap();
    git(&linked, &["add", "added.txt"]);
    reject(&["diff", "--cached", "--stat", "--", "added.txt"]);
    git(
        &linked,
        &["update-index", "--assume-unchanged", "added.txt"],
    );
    reject(&["diff", "--cached", "--stat", "--", "added.txt"]);
    assert_eq!(fs::read(admin.join("HEAD")).unwrap(), head_before);
    assert_eq!(fs::read(repo.join(".git/index")).unwrap(), primary);
    assert!(!admin.join("index.lock").exists());
    compare(&repo, &cached);
    println!(
        "PASS {format}: staged changes, unborn and detached HEAD, relative paths and refusals"
    );
}
