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

fn staged_raw_unborn_fixture(stock: &Path, native: &Path, scope: &Path, format: &str) {
    let root = scope.join("new checkout");
    let nested = root.join("review");
    fs::create_dir_all(&nested).unwrap();
    let git = |args: &[&str]| checked(run(stock, &root, scope, args));
    git(&["init", "-b", "topic/start", &format!("--object-format={format}")]);
    git(&["config", "--local", "--no-includes", "core.autocrlf", "false"]);
    let git_dir = root.join(".git");
    let head = git_dir.join("HEAD");
    let index = git_dir.join("index");
    let config = git_dir.join("config");
    let loose = git_dir.join("refs/heads/topic/start");
    let packed = git_dir.join("packed-refs");
    let snapshot = || {
        [&head, &index, &config, &loose, &packed].map(|path| match fs::read(path) {
            Ok(bytes) => Some(bytes),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => None,
            Err(error) => panic!("{path:?}: {error}"),
        })
    };
    let mut comparisons = 0;
    let mut compare = |cwd: &Path, tail: &[&str], expected_bytes: &[u8]| {
        let mut args = vec!["diff", "--cached", "--raw", "--no-abbrev", "--find-renames=100%"];
        args.extend(tail);
        let before = snapshot();
        let oracle_index = scope.join("temp").join(format!("oracle-{comparisons}.index"));
        if index.exists() {
            fs::copy(&index, &oracle_index).unwrap();
        }
        let expected = command(stock, cwd, scope, &args).env("GIT_INDEX_FILE", oracle_index).output().unwrap();
        assert!(expected.status.success(), "stock {format} {args:?}: {expected:?}");
        assert_eq!(expected.stdout, expected_bytes, "stock {format} {args:?}");
        let actual = run(native, cwd, scope, &args);
        assert_eq!(actual.status, expected.status, "{format} {args:?}: {actual:?}");
        assert_eq!(actual.stdout, expected.stdout, "{format} {args:?}");
        assert_eq!(actual.stderr, expected.stderr, "{format} {args:?}");
        assert_eq!(snapshot(), before);
        assert!(!index.with_extension("lock").exists());
        comparisons += 1;
    };

    assert_eq!(fs::read_to_string(&head).unwrap().trim_end(), "ref: refs/heads/topic/start");
    assert!(!index.exists() && !loose.exists() && !packed.exists());
    compare(&root, &[], b"");
    fs::write(root.join("readme.txt"), b"first change\n").unwrap();
    fs::write(nested.join("café.bin"), b"\x00data").unwrap();
    git(&["add", "--", "readme.txt", "review/café.bin"]);
    git(&["update-index", "--chmod=+x", "--", "readme.txt"]);
    let oid = |name| String::from_utf8(git(&["rev-parse", name])).unwrap().trim().to_owned();
    let first = oid(":readme.txt");
    let second = oid(":review/café.bin");
    let zero = "0".repeat(if format == "sha1" { 40 } else { 64 });
    let text = format!(
        ":000000 100755 {zero} {first} A\treadme.txt\n\
         :000000 100644 {zero} {second} A\t\"review/caf\\303\\251.bin\"\n");
    let nul = format!(
        ":000000 100755 {zero} {first} A\0readme.txt\0\
         :000000 100644 {zero} {second} A\0review/café.bin\0");
    compare(&root, &[], text.as_bytes());
    compare(&root, &["-z"], nul.as_bytes());
    compare(&nested, &["-z", "--", "café.bin"],
        format!(":000000 100644 {zero} {second} A\0review/café.bin\0").as_bytes());
    compare(&nested, &["-z", "--", "caf"], b"");

    // An unrelated packed tag does not create the current branch.
    git(&["update-ref", "refs/tags/fixture-blob", &second]);
    git(&["pack-refs", "--all"]);
    assert!(packed.is_file() && !loose.exists());
    compare(&root, &["-z"], nul.as_bytes());
    let saved_index = fs::read(&index).unwrap();
    let batch = nested.join("batch");
    fs::create_dir(&batch).unwrap();
    let stage_batch = |from, to| {
        for at in from..to {
            fs::write(batch.join(format!("{at:04}.txt")), b"first change\n").unwrap();
        }
        git(&["add", "--", "review/batch"]);
    };
    stage_batch(0, 127);
    let mut expected = format!(":000000 100755 {zero} {first} A\0readme.txt\0");
    for at in 0..127 {
        expected.push_str(&format!(":000000 100644 {zero} {first} A\0review/batch/{at:04}.txt\0"));
    }
    expected.push_str(&format!(":000000 100644 {zero} {second} A\0review/café.bin\0"));
    compare(&root, &["-z"], expected.as_bytes());

    // There are no possible renames among 129 additions, but the raw scan
    // must still refuse when the ordinary limit of 1024 changed rows is exceeded.
    stage_batch(127, 1023);
    let before_limit = snapshot();
    let args = ["diff", "--cached", "--raw", "--no-abbrev", "--find-renames=100%", "-z"];
    let limit = run(native, &root, scope, &args);
    assert!(!limit.status.success() && limit.stdout.is_empty(), "{format}: {limit:?}");
    assert!(String::from_utf8_lossy(&limit.stderr).contains("exceeds the native status limit"));
    assert_eq!(snapshot(), before_limit);
    fs::write(&index, saved_index).unwrap();

    let observe_stock = |label| {
        let before = snapshot();
        let oracle = scope.join("temp/invalid-head.index");
        fs::copy(&index, &oracle).unwrap();
        let stock_result = command(stock, &root, scope, &args)
            .env("GIT_INDEX_FILE", oracle).output().unwrap();
        println!("{format} {label}: stock status {:?}, {} stdout bytes; MRML refuses",
            stock_result.status.code(), stock_result.stdout.len());
        assert_eq!(snapshot(), before);
    };
    let saved_head = fs::read(&head).unwrap();
    let saved_packed = fs::read(&packed).unwrap();
    let mut refusals = 0;
    let mut refuse = || {
        let before = snapshot();
        let result = run(native, &root, scope, &["diff", "--cached", "--raw", "--no-abbrev", "--find-renames=100%", "-z"]);
        assert!(!result.status.success() && result.stdout.is_empty(), "{format}: {result:?}");
        assert_eq!(snapshot(), before);
        assert!(!index.with_extension("lock").exists());
        refusals += 1;
    };
    fs::remove_file(&head).unwrap();
    refuse();
    for record in [
        "not a HEAD record\n", "ref: refs/heads/../wrong\n", "ref: refs/tags/missing\n",
        "ref: refs/heads/topic/start\n\n",
    ] {
        fs::write(&head, record).unwrap();
        refuse();
        if record == "not a HEAD record\n" {
            observe_stock("malformed HEAD");
        }
    }
    let missing = "a".repeat(zero.len());
    fs::write(&head, format!("{missing}\n")).unwrap();
    refuse();
    observe_stock("dangling detached HEAD");
    fs::write(&head, &saved_head).unwrap();
    fs::create_dir_all(loose.parent().unwrap()).unwrap();
    for record in [format!("{missing}\n"), "bad object id\n".to_owned()] {
        fs::write(&loose, record).unwrap();
        refuse();
    }
    fs::remove_file(&loose).unwrap();
    fs::write(&packed, format!("{missing} refs/heads/topic/start\n")).unwrap();
    refuse();
    fs::write(&packed, b"bad packed ref record\n").unwrap();
    refuse();
    fs::write(&packed, &saved_packed).unwrap();
    assert_eq!(fs::read(&head).unwrap(), saved_head);
    assert!(!loose.exists());
    refusals += 1;
    println!("PASS {format}: {comparisons} unborn exact-mode stock comparisons and {refusals} empty-output refusals");
}
fn staged_raw_fixture(
    stock: &Path, native: &Path, root: &Path, format: &str, exact: bool, integrated: bool,
) {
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
        if exact {
            let text = format!(
                ":000000 100644 {zero} {added} A\treview/add.txt\n\
                 :100644 000000 {deleted} {zero} D\treview/delete.txt\n\
                 :100644 100755 {renamed} {renamed} R100\t\"review/caf\\303\\251 old.txt\"\t\"review/d\\303\\251plac\\303\\251 new.txt\"\n\
                 :100644 100755 {mode} {mode} M\treview/mode.txt\n\
                 :100644 100644 {before_edit} {edited} M\treview/modify.txt\n");
            compare(cwd, &["diff", "--cached", "--raw", "--no-abbrev", "--find-renames=100%"], text.as_bytes());
            let nul = format!(
                ":000000 100644 {zero} {added} A\0review/add.txt\0\
                 :100644 000000 {deleted} {zero} D\0review/delete.txt\0\
                 :100644 100755 {renamed} {renamed} R100\0review/café old.txt\0review/déplacé new.txt\0\
                 :100644 100755 {mode} {mode} M\0review/mode.txt\0\
                 :100644 100644 {before_edit} {edited} M\0review/modify.txt\0");
            compare(&dir, &["diff", "--raw", "--staged", "--no-abbrev", "--find-renames=100%", "-z", "--", "."], nul.as_bytes());
            let deletion = format!(":100644 000000 {renamed} {zero} D\0review/café old.txt\0");
            let creation = format!(":000000 100755 {zero} {renamed} A\0review/déplacé new.txt\0");
            compare(&dir, &["diff", "--cached", "--raw", "--no-abbrev", "--find-renames=100%", "-z", "--", "café old.txt"], deletion.as_bytes());
            compare(&dir, &["diff", "--cached", "--raw", "--no-abbrev", "--find-renames=100%", "-z", "--", "déplacé new.txt"], creation.as_bytes());
            compare(cwd, &["diff", "--cached", "--raw", "--no-abbrev", "--no-renames", "-z", "--", "review/café old.txt", "review/déplacé new.txt"],
                format!("{deletion}{creation}").as_bytes());
            if integrated {
                assert_eq!(protected.map(|path| fs::read(path).unwrap()), snapshots);
                assert!(!index.with_extension("lock").exists());
                continue;
            }
            compare(&dir, &["diff", "--cached", "--raw", "--no-abbrev", "--find-renames=100%", "--", "modify.txt"],
                format!(":100644 100644 {before_edit} {edited} M\treview/modify.txt\n").as_bytes());
            compare(&dir, &["diff", "--cached", "--raw", "--no-abbrev", "--find-renames=100%", "-z", "--", "unchanged.txt"], b"");
        } else {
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
        }

        let mut refuse = |args: &[&str]| {
            let result = run(native, &dir, root, args);
            assert!(!result.status.success() && result.stdout.is_empty(), "{format} {args:?}: {result:?}");
            refusals += 1;
        };
        for args in [
            &["diff", "--cached", "--raw"][..],
            &["diff", "--raw", "--no-abbrev"][..],
            &["diff", "--cached", "--raw", "--no-abbrev"][..],
            &["diff", "--cached", "--raw", "--no-abbrev", "--find-renames=100%", "--no-renames"][..],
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
        if exact {
            let second_destination = dir.join("competing.txt");
            fs::copy(dir.join("déplacé new.txt"), &second_destination).unwrap();
            git(cwd, &["add", "--", "review/competing.txt"]);
            let ambiguous_index = fs::read(&index).unwrap();
            let args = ["diff", "--cached", "--raw", "--no-abbrev", "--find-renames=100%", "-z"];
            let oracle_index = root.join("temp/ambiguous-oracle-index");
            fs::copy(&index, &oracle_index).unwrap();
            let stock_choice = checked(command(stock, &dir, root, &args)
                .env("GIT_INDEX_FILE", oracle_index).output().unwrap());
            assert!(stock_choice.windows(6).any(|bytes| bytes == b" R100\0"));
            refuse(&args);
            assert_eq!(fs::read(&index).unwrap(), ambiguous_index);
            fs::write(&index, prior).unwrap();
            fs::remove_file(second_destination).unwrap();
        }        assert_eq!(protected.map(|path| fs::read(path).unwrap()), snapshots);
        assert!(!index.with_extension("lock").exists());
    }
    if integrated {
        println!("PASS {format}: {comparisons} committed primary and detached linked stock comparisons");
        return;
    }
    if exact {
        let repo = root.join("rename bounds");
        let old_dir = repo.join("old");
        let new_dir = repo.join("new");
        fs::create_dir_all(&old_dir).unwrap();
        fs::create_dir(&new_dir).unwrap();
        git(&repo, &["init", "-b", "main", &format!("--object-format={format}")]);
        git(&repo, &["config", "--local", "--no-includes", "user.name", "Fixture"]);
        git(&repo, &["config", "--local", "--no-includes", "user.email", "fixture@example.invalid"]);
        git(&repo, &["config", "--local", "--no-includes", "core.autocrlf", "false"]);
        for at in 0..129 {
            fs::write(old_dir.join(format!("{at:03}.txt")), format!("unique content {at}\n")).unwrap();
        }
        git(&repo, &["add", "."]);
        git(&repo, &["commit", "-m", "bounded exact rename sources"]);
        for at in 0..128 {
            let name = format!("{at:03}.txt");
            fs::rename(old_dir.join(&name), new_dir.join(&name)).unwrap();
        }
        git(&repo, &["add", "-A"]);
        let args = ["diff", "--cached", "--raw", "--no-abbrev", "--find-renames=100%", "-z"];
        let index = repo.join(".git/index");
        let old_index = fs::read(&index).unwrap();
        let oracle_index = root.join("temp/bounds-oracle-index");
        fs::copy(&index, &oracle_index).unwrap();
        let expected = command(stock, &repo, root, &args).env("GIT_INDEX_FILE", oracle_index).output().unwrap();
        assert!(expected.status.success(), "{expected:?}");
        assert_eq!(expected.stdout.windows(6).filter(|bytes| *bytes == b" R100\0").count(), 128);
        let actual = run(native, &repo, root, &args);
        assert_eq!(actual.status, expected.status, "{actual:?}");
        assert_eq!(actual.stdout, expected.stdout);
        assert_eq!(actual.stderr, expected.stderr);
        assert_eq!(fs::read(&index).unwrap(), old_index);
        comparisons += 1;

        let refuse_limit = || {
            let before = fs::read(&index).unwrap();
            let result = run(native, &repo, root, &args);
            assert!(!result.status.success() && result.stdout.is_empty(), "{format}: {result:?}");
            assert!(String::from_utf8_lossy(&result.stderr).contains("exceeds the native status limit"),
                "{format}: {result:?}");
            assert_eq!(fs::read(&index).unwrap(), before);
        };
        fs::write(new_dir.join("extra.txt"), b"unmatched addition\n").unwrap();
        git(&repo, &["add", "-A"]);
        refuse_limit(); // 129 additions, 128 deletions
        fs::remove_file(new_dir.join("extra.txt")).unwrap();
        fs::remove_file(old_dir.join("128.txt")).unwrap();
        git(&repo, &["add", "-A"]);
        refuse_limit(); // 128 additions, 129 deletions
        refusals += 2;
        println!("PASS {format}: the raw exact matcher accepts 128 pairs and refuses either side at 129");
    }    println!("PASS {format}: {comparisons} exact staged raw comparisons and {refusals} empty-output refusals");
}
fn main() {
    let args: Vec<_> = env::args_os().skip(1).collect();
    let integrated = args.get(3).is_some_and(|arg| arg == "--staged-raw-unborn-exact");
    let staged_raw_exact = args.get(3).is_some_and(|arg| arg == "--staged-raw-exact");
    let staged_raw = args.get(3).is_some_and(|arg| arg == "--staged-raw");
    let cached = args.get(3).is_some_and(|arg| arg == "--cached");
    let detail = args.get(3).is_some_and(|arg| arg == "--linked-detail");
    let cached_detail = args.get(3).is_some_and(|arg| arg == "--cached-detail");
    let head_detail = args.get(3).is_some_and(|arg| arg == "--head-detail");
    let path_detail = args.get(3).is_some_and(|arg| arg == "--path-detail");
    assert_eq!(
        args.len(),
        if integrated || staged_raw_exact || staged_raw || cached || detail || cached_detail || head_detail || path_detail {
            4
        } else {
            3
        }
    );
    let [stock, native, root] = [&args[0], &args[1], &args[2]].map(Path::new);
    assert!(stock.is_absolute() && native.is_absolute() && root.is_absolute());
    fs::create_dir(root).unwrap();
    for format in ["sha1", "sha256"] {
        if integrated || staged_raw_exact || staged_raw {
            let scope = root.join(format);
            fs::create_dir_all(scope.join("temp")).unwrap();
            if integrated {
                staged_raw_unborn_fixture(stock, native, &scope, format);
            }
            staged_raw_fixture(stock, native, &scope, format, staged_raw_exact || integrated, integrated);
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
