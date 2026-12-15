// Compile with rustc and pass STOCK_GIT MRML_GIT NEW_SCRATCH, all absolute paths.
// Stock Git provisions the disposable local clone and supplies independent expected bytes.
use std::{
    env, fs,
    path::Path,
    process::{Command, Output},
};

fn run(exe: &Path, cwd: &Path, args: &[&str], home: &Path) -> Output {
    let mut command = Command::new(exe);
    let status = matches!(args, ["status", ..] | ["-C", _, "status", ..]);
    if status {
        command
            .env("GIT_ATTR_NOSYSTEM", "1")
            .env("GIT_OPTIONAL_LOCKS", "0")
            .env("XDG_CONFIG_HOME", home);
    }
    let config = if status {
        Path::new(if cfg!(windows) { "NUL" } else { "/dev/null" }).to_path_buf()
    } else {
        home.join("empty-config")
    };
    command
        .args(args)
        .current_dir(cwd)
        .env("HOME", home)
        .env("USERPROFILE", home)
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_CONFIG_GLOBAL", config)
        .env("GIT_TERMINAL_PROMPT", "0")
        .env("PATH", home.join("no-executables"))
        .output()
        .unwrap()
}
fn ok(result: Output) -> Vec<u8> {
    assert!(
        result.status.success(),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
    result.stdout
}
fn main() {
    let args: Vec<_> = env::args_os().skip(1).collect();
    let short_branch = args.get(3).is_some_and(|arg| arg == "--short-branch");
    let recovery_log = args.get(3).is_some_and(|arg| arg == "--recovery-log");
    let recovery_log_limit = args.get(3).is_some_and(|arg| arg == "--recovery-log-limit");
    let worktree_list = args.get(3).is_some_and(|arg| arg == "--worktree-list");
    let rev_parse_head = args.get(3).is_some_and(|arg| arg == "--rev-parse-head");
    let linked_show = args.get(3).is_some_and(|arg| arg == "--linked-show");
    let linked_count = args.get(3).is_some_and(|arg| arg == "--linked-count");
    assert_eq!(
        args.len(),
        if short_branch || recovery_log || recovery_log_limit || worktree_list
            || rev_parse_head || linked_show || linked_count
        {
            4
        } else {
            3
        }
    );
    let (stock, native, root) = (
        Path::new(&args[0]),
        Path::new(&args[1]),
        Path::new(&args[2]),
    );
    assert!(stock.is_absolute() && native.is_absolute() && root.is_absolute());
    fs::create_dir(root).unwrap();
    if short_branch {
        fs::create_dir(root.join("git")).unwrap();
    }
    for fmt in ["sha1", "sha256"] {
        if linked_show {
            linked_show_fixture(stock, native, root, fmt);
            continue;
        }
        if linked_count {
            linked_count_fixture(stock, native, root, fmt);
            continue;
        }
        if rev_parse_head {
            rev_parse_head_fixture(stock, native, root, fmt);
            continue;
        }
        if recovery_log {
            recovery_log_fixture(stock, native, root, fmt);
            continue;
        }
        if recovery_log_limit {
            recovery_log_limit_fixture(stock, native, root, fmt);
            continue;
        }
        if worktree_list {
            worktree_list_fixture(stock, native, root, fmt);
            continue;
        }
        if short_branch {
            short_branch_fixture(stock, native, root, fmt);
            continue;
        }
        let repo = root.join(fmt);
        fs::create_dir(&repo).unwrap();
        let git = |args: &[&str]| ok(run(stock, &repo, args, root));
        git(&["init", "-b", "main", &format!("--object-format={fmt}")]);
        let path = "docs/selected data";
        fs::create_dir(repo.join("docs")).unwrap();
        fs::write(repo.join(path), b"old\0\xff\r\n").unwrap();
        git(&["add", "--", path]);
        let commit = |s| {
            git(&[
                "-c",
                "user.name=Fixture",
                "-c",
                "user.email=fixture@example.invalid",
                "commit",
                "--no-gpg-sign",
                "--allow-empty",
                "-m",
                s,
            ]);
        };
        commit("initial");
        git(&["checkout", "-b", "side"]);
        commit("side");
        git(&["checkout", "main"]);
        fs::write(repo.join(path), b"new\0\xfe\n").unwrap();
        git(&["add", "--", path]);
        commit("main");
        git(&[
            "-c",
            "user.name=Fixture",
            "-c",
            "user.email=fixture@example.invalid",
            "merge",
            "--no-ff",
            "side",
            "-m",
            "merge",
        ]);
        let clone = root.join(format!("{fmt}-shadow"));
        git(&[
            "clone",
            "--no-local",
            repo.to_str().unwrap(),
            clone.to_str().unwrap(),
        ]);
        fs::write(clone.join(path), b"pending edit").unwrap();
        let lock = clone.join(".git/index.lock");
        fs::write(&lock, b"foreign fixture lock").unwrap();
        let index = fs::read(clone.join(".git/index")).unwrap();
        let root_id = String::from_utf8(git(&["rev-list", "--max-parents=0", "HEAD"])).unwrap();
        for (rev, content, count) in [
            ("HEAD", b"new\0\xfe\n".as_slice(), "4\n"),
            (root_id.trim(), b"old\0\xff\r\n".as_slice(), "1\n"),
        ] {
            for (cmd, expected) in [
                (vec!["rev-list", "--count", rev], count.as_bytes()),
                (vec!["show", &format!("{rev}:{path}")], content),
            ] {
                assert_eq!(ok(run(stock, &clone, &cmd, root)), expected);
                assert_eq!(ok(run(native, &clone, &cmd, root)), expected);
            }
        }
        for cmd in [
            vec!["show", "HEAD:docs"],
            vec!["show", "HEAD:absent"],
            vec!["show", "HEAD:../file"],
            vec!["rev-list", "--count", "absent"],
        ] {
            let r = run(native, &clone, &cmd, root);
            assert!(!r.status.success() && r.stdout.is_empty());
        }
        fs::write(clone.join(".git/shallow"), root_id.as_bytes()).unwrap();
        let r = run(native, &clone, &["rev-list", "--count", "HEAD"], root);
        assert!(!r.status.success() && r.stdout.is_empty());
        assert_eq!(fs::read(lock).unwrap(), b"foreign fixture lock");
        assert_eq!(fs::read(clone.join(".git/index")).unwrap(), index);
        assert_eq!(fs::read(clone.join(path)).unwrap(), b"pending edit");
        println!("PASS {fmt} disposable clone, historical bytes and merge counts");
    }
}

fn short_branch_fixture(stock: &Path, native: &Path, root: &Path, format: &str) {
    let repo = root.join(format);
    fs::create_dir(&repo).unwrap();
    let git = |cwd: &Path, args: &[&str]| ok(run(stock, cwd, args, root));
    let view = ["status", "--short", "--branch"];
    let compare = |cwd: &Path, prefix: &str| {
        let expected = git(cwd, &view);
        assert!(
            expected.starts_with(prefix.as_bytes()),
            "{format} {expected:?}"
        );
        assert_eq!(ok(run(native, cwd, &view, root)), expected);
    };
    git(
        &repo,
        &["init", "-b", "main", &format!("--object-format={format}")],
    );
    git(&repo, &["config", "core.autocrlf", "false"]);
    git(&repo, &["config", "user.name", "Fixture"]);
    git(&repo, &["config", "user.email", "fixture@example.invalid"]);
    compare(&repo, "## No commits yet on main\n");
    let path = "tracked file.txt";
    let nested = "outer dir/nested folder";
    let inside = "outer dir/nested folder/inside file.txt";
    let sibling = "outer dir/sibling folder/sibling file.txt";
    let outside = "outside file.txt";
    for name in [path, inside, sibling, outside] {
        let file = repo.join(name);
        fs::create_dir_all(file.parent().unwrap()).unwrap();
        fs::write(file, b"base\n").unwrap();
    }
    git(&repo, &["add", "--", path, inside, sibling, outside]);
    compare(&repo, "## No commits yet on main\n");
    git(&repo, &["commit", "--no-gpg-sign", "-m", "base"]);
    compare(&repo, "## main\n");

    let linked = root.join(format!("{format} linked"));
    git(
        &repo,
        &["worktree", "add", "-b", "side", linked.to_str().unwrap()],
    );
    compare(&linked, "## side\n");
    fs::write(linked.join(path), b"staged\n").unwrap();
    git(&linked, &["add", "--", path]);
    fs::write(linked.join(path), b"staged plus working change\n").unwrap();
    fs::write(linked.join("untracked.txt"), b"untracked\n").unwrap();
    let marker = fs::read_to_string(linked.join(".git")).unwrap();
    let admin = Path::new(marker.trim().strip_prefix("gitdir: ").unwrap());
    let index = fs::read(admin.join("index")).unwrap();
    let main_index = fs::read(repo.join(".git/index")).unwrap();
    compare(&linked, "## side\nMM ");
    compare(&repo, "## main\n");
    assert_eq!(fs::read(admin.join("index")).unwrap(), index);
    git(&linked, &["switch", "--detach"]);
    let detached_index = fs::read(admin.join("index")).unwrap();
    compare(&linked, "## HEAD (no branch)\nMM ");
    assert_eq!(fs::read(admin.join("index")).unwrap(), detached_index);
    assert_eq!(fs::read(repo.join(".git/index")).unwrap(), main_index);
    assert_eq!(
        fs::read(linked.join(path)).unwrap(),
        b"staged plus working change\n"
    );

    if cfg!(windows) {
        let future = root.join(format!("{format} unborn"));
        git(
            &repo,
            &[
                "worktree",
                "add",
                "--orphan",
                "-b",
                "future",
                future.to_str().unwrap(),
            ],
        );
        compare(&future, "## No commits yet on future\n");
    }
    git(&repo, &["config", "remote.fixture.url", "."]);
    git(
        &repo,
        &[
            "config",
            "remote.fixture.fetch",
            "+refs/heads/*:refs/remotes/fixture/*",
        ],
    );
    git(&repo, &["config", "branch.main.remote", "fixture"]);
    git(&repo, &["config", "branch.main.merge", "refs/heads/main"]);
    let tracking = "refs/remotes/fixture/main";
    let base = String::from_utf8(git(&repo, &["rev-parse", "HEAD"])).unwrap();
    let tree = String::from_utf8(git(&repo, &["rev-parse", "HEAD^{tree}"])).unwrap();
    git(&repo, &["update-ref", tracking, base.trim()]);
    git(&repo, &["pack-refs", "--all"]);
    compare(&repo, "## main...fixture/main\n");

    let remote_tip = String::from_utf8(git(
        &repo,
        &[
            "commit-tree",
            tree.trim(),
            "-p",
            base.trim(),
            "-m",
            "remote child",
        ],
    ))
    .unwrap();
    git(&repo, &["update-ref", tracking, remote_tip.trim()]);
    compare(&repo, "## main...fixture/main [behind 1]\n");

    git(
        &repo,
        &[
            "commit",
            "--allow-empty",
            "--no-gpg-sign",
            "-m",
            "local child",
        ],
    );
    compare(&repo, "## main...fixture/main [ahead 1, behind 1]\n");
    git(&repo, &["update-ref", tracking, base.trim()]);
    compare(&repo, "## main...fixture/main [ahead 1]\n");

    git(&linked, &["switch", "side"]);
    git(&repo, &["config", "branch.side.remote", "fixture"]);
    git(&repo, &["config", "branch.side.merge", "refs/heads/main"]);
    compare(&linked, "## side...fixture/main\nMM ");

    for name in [inside, sibling, outside] {
        fs::write(linked.join(name), b"changed working contents\n").unwrap();
    }
    let nested_cwd = linked.join(nested);
    let linked_index = fs::read(admin.join("index")).unwrap();
    let common_index = fs::read(repo.join(".git/index")).unwrap();
    let expected = git(&nested_cwd, &view);
    let displayed = String::from_utf8_lossy(&expected);
    assert!(displayed.starts_with("## side...fixture/main\n"));
    for row in [
        " M \"inside file.txt\"\n",
        " M \"../sibling folder/sibling file.txt\"\n",
        " M \"../../outside file.txt\"\n",
        "MM \"../../tracked file.txt\"\n",
        "?? ../../untracked.txt\n",
    ] {
        assert!(displayed.contains(row), "missing {row:?} in {displayed:?}");
    }
    assert_eq!(ok(run(native, &nested_cwd, &view, root)), expected);
    let mut file_start = vec!["-C", "inside file.txt"];
    file_start.extend(view);
    for client in [stock, native] {
        let refused = run(client, &nested_cwd, &file_start, root);
        assert!(!refused.status.success() && refused.stdout.is_empty());
    }
    #[cfg(windows)]
    {
        let wrong_case = linked.join("OUTER DIR/NESTED FOLDER");
        if wrong_case.is_dir() {
            assert_eq!(git(&wrong_case, &view), expected);
            assert_eq!(ok(run(native, &wrong_case, &view, root)), expected);
        }
    }
    assert_eq!(fs::read(admin.join("index")).unwrap(), linked_index);
    assert_eq!(fs::read(repo.join(".git/index")).unwrap(), common_index);
    assert_eq!(fs::read(repo.join(outside)).unwrap(), b"base\n");

    git(&repo, &["update-ref", "-d", tracking]);
    compare(&repo, "## main...fixture/main [gone]\n");
    let refuses = || {
        let result = run(native, &repo, &view, root);
        assert!(!result.status.success() && result.stdout.is_empty());
    };
    let gone = repo.join(".git").join(tracking);
    fs::create_dir_all(gone.parent().unwrap()).unwrap();
    fs::write(&gone, format!("{}\n", "1".repeat(base.trim().len()))).unwrap();
    refuses();
    fs::remove_file(&gone).unwrap();

    git(
        &repo,
        &[
            "config",
            "--add",
            "remote.fixture.fetch",
            "^refs/heads/excluded",
        ],
    );
    refuses();
    println!(
        "PASS {format}: equal, ahead, behind, diverged, gone, linked branch and refusal controls"
    );
}

fn recovery_log_fixture(stock: &Path, native: &Path, root: &Path, fmt: &str) {
    let repo = root.join(fmt);
    let linked = root.join(format!("{fmt} linked checkout"));
    fs::create_dir(&repo).unwrap();
    let git = |cwd: &Path, args: &[&str]| ok(run(stock, cwd, args, root));
    let compare = |cwd: &Path| {
        let args = ["log", "--oneline", "--decorate", "-20"];
        let expected = git(cwd, &args);
        assert_eq!(
            ok(run(native, cwd, &args, root)),
            expected,
            "decoration mismatch in {cwd:?}",
        );
        String::from_utf8(expected).unwrap()
    };
    let commit = |cwd: &Path, title: &str| {
        git(
            cwd,
            &["commit", "--no-gpg-sign", "--allow-empty", "-m", title],
        );
    };
    git(
        &repo,
        &["init", "-b", "main", &format!("--object-format={fmt}")],
    );
    git(&repo, &["config", "user.name", "Fixture"]);
    git(&repo, &["config", "user.email", "fixture@example.invalid"]);
    fs::write(repo.join("tracked.txt"), b"base\n").unwrap();
    git(&repo, &["add", "tracked.txt"]);
    commit(&repo, "fixture root");
    git(
        &repo,
        &["worktree", "add", "-b", "side", linked.to_str().unwrap()],
    );
    commit(&repo, "primary child");
    commit(&linked, "linked subject\ncontinued\n\nignored body");
    git(
        &linked,
        &["merge", "--no-ff", "-m", "merge primary", "main"],
    );
    git(&linked, &["branch", "alpha"]);
    git(&linked, &["tag", "aaa"]);
    git(&linked, &["tag", "-a", "zzz", "-m", "annotated"]);
    git(&linked, &["update-ref", "refs/remotes/origin/main", "HEAD"]);
    git(
        &linked,
        &[
            "symbolic-ref",
            "refs/remotes/origin/HEAD",
            "refs/remotes/origin/main",
        ],
    );
    let marker = fs::read_to_string(linked.join(".git")).unwrap();
    let admin = Path::new(marker.trim().strip_prefix("gitdir: ").unwrap());

    fs::write(linked.join("tracked.txt"), b"pending local edit\n").unwrap();
    let linked_index = fs::read(admin.join("index")).unwrap();
    let primary_index = fs::read(repo.join(".git/index")).unwrap();
    let linked_head = fs::read(admin.join("HEAD")).unwrap();
    let primary_head = fs::read(repo.join(".git/HEAD")).unwrap();
    let attached = compare(&linked);
    assert!(attached.contains(
        " (HEAD -> side, tag: zzz, tag: aaa, origin/main, origin/HEAD, alpha) merge primary\n"
    ));
    assert!(attached.contains(" linked subject continued\n"));
    assert!(compare(&repo).contains(" (HEAD -> main) primary child\n"));
    git(&repo, &["pack-refs", "--all"]);
    git(&repo, &["repack", "-ad"]);
    assert_eq!(compare(&linked), attached);
    assert_eq!(fs::read(admin.join("index")).unwrap(), linked_index);
    assert_eq!(fs::read(repo.join(".git/index")).unwrap(), primary_index);
    assert_eq!(fs::read(admin.join("HEAD")).unwrap(), linked_head);
    assert_eq!(fs::read(repo.join(".git/HEAD")).unwrap(), primary_head);
    assert_eq!(
        fs::read(linked.join("tracked.txt")).unwrap(),
        b"pending local edit\n"
    );
    assert_eq!(fs::read(repo.join("tracked.txt")).unwrap(), b"base\n");
    git(&linked, &["switch", "--detach"]);
    assert!(compare(&linked).contains(
        " (HEAD, tag: zzz, tag: aaa, origin/main, origin/HEAD, side, alpha) merge primary\n"
    ));
    for index in 0..21 {
        commit(&linked, &format!("next fixture {index}"));
    }
    let recent = compare(&linked);
    assert_eq!(recent.lines().count(), 20);
    assert!(recent.contains(" (HEAD) next fixture 20\n"));
    assert!(recent.ends_with(" next fixture 1\n"));
    git(&repo, &["config", "core.abbrev", "12"]);
    let refused = run(
        native,
        &linked,
        &["log", "--oneline", "--decorate", "-20"],
        root,
    );
    assert!(!refused.status.success() && refused.stdout.is_empty());

    println!(
        "PASS {fmt}: decorated recovery log, linked and detached HEAD, packed refs/objects, bounded output and config refusal"
    );
}

fn recovery_log_limit_fixture(stock: &Path, native: &Path, root: &Path, fmt: &str) {
    let primary = root.join(fmt);
    let linked = root.join(format!("{fmt}-side"));
    fs::create_dir(&primary).unwrap();
    let xdg = root.join("log-xdg");
    fs::create_dir_all(xdg.join("git")).unwrap();
    let invoke = |exe: &Path, cwd: &Path, args: &[&str]| {
        Command::new(exe)
            .args(args)
            .current_dir(cwd)
            .env_clear()
            .envs(env::vars_os().filter(|(name, _)| {
                matches!(name.to_str(), Some("SystemRoot" | "WINDIR" | "TEMP" | "TMP"))
            }))
            .env("PATH", root.join("no-executables"))
            .env("HOME", root)
            .env("USERPROFILE", root)
            .env("XDG_CONFIG_HOME", &xdg)
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("GIT_ATTR_NOSYSTEM", "1")
            .env("GIT_CONFIG_GLOBAL", root.join("empty-config"))
            .env("GIT_OPTIONAL_LOCKS", "0")
            .env("GIT_AUTHOR_DATE", "2026-12-07T12:00:00Z")
            .env("GIT_COMMITTER_DATE", "2026-12-07T12:00:00Z")
            .stdin(std::process::Stdio::null())
            .output()
            .unwrap()
    };
    let git = |cwd: &Path, args: &[&str]| ok(invoke(stock, cwd, args));
    let id = |cwd: &Path, args: &[&str]| {
        String::from_utf8(git(cwd, args)).unwrap().trim_end().to_owned()
    };

    git(&primary, &["init", "-q", "-b", "main", &format!("--object-format={fmt}")]);
    git(&primary, &["config", "--local", "user.name", "Disposable Fixture"]);
    git(&primary, &["config", "--local", "user.email", "fixture@example.invalid"]);
    git(&primary, &["config", "--local", "core.autocrlf", "false"]);
    fs::write(primary.join("tracked.txt"), b"base\n").unwrap();
    git(&primary, &["add", "--", "tracked.txt"]);
    let tree = id(&primary, &["write-tree"]);
    let first = id(&primary, &["-c", "commit.gpgSign=false", "commit-tree", &tree, "-m", "First"]);
    let child = |parent: &str, subject: &str| {
        id(&primary, &[
            "-c", "commit.gpgSign=false", "commit-tree", &tree, "-p", parent, "-m", subject,
        ])
    };
    let middle = child(&first, "Middle");
    let last = child(&middle, "Primary tip");
    git(&primary, &["update-ref", "refs/heads/main", &last]);
    git(&primary, &["worktree", "add", "-q", "-b", "side", linked.to_str().unwrap(), &middle]);

    let first_id = id(&primary, &["rev-parse", "--short", &first]);
    let middle_id = id(&primary, &["rev-parse", "--short", &middle]);
    let last_id = id(&primary, &["rev-parse", "--short", &last]);
    let primary_row = format!("{last_id} (HEAD -> main) Primary tip\n");
    let middle_row = format!("{middle_id} (side) Middle\n");
    let linked_rows = format!("{middle_id} (HEAD -> side) Middle\n{first_id} First\n");
    let marker = fs::read_to_string(linked.join(".git")).unwrap();
    let admin = Path::new(marker.trim_end().strip_prefix("gitdir: ").unwrap());
    let paths = [
        primary.join(".git/HEAD"), primary.join(".git/index"), primary.join(".git/config"),
        primary.join(".git/refs/heads/main"), primary.join(".git/refs/heads/side"),
        linked.join(".git"), admin.join("HEAD"), admin.join("index"),
        primary.join("tracked.txt"), linked.join("tracked.txt"),
    ];
    let snapshot = || paths.iter().map(|path| fs::read(path).unwrap()).collect::<Vec<_>>();
    let before = snapshot();
    for (cwd, option, expected) in [
        (&primary, "--max-count=1", primary_row.clone()),
        (&primary, "--max-count=2", format!("{primary_row}{middle_row}")),
        (&linked, "--max-count=2", linked_rows.clone()),
        (&linked, "--max-count=20", linked_rows),
    ] {
        let args = ["log", "--oneline", "--decorate", option];
        for exe in [stock, native] {
            let result = invoke(exe, cwd, &args);
            assert!(result.status.success() && result.stderr.is_empty(), "{fmt}: {result:?}");
            assert_eq!(result.stdout, expected.as_bytes(), "{fmt}: {exe:?} {args:?}");
            assert_eq!(snapshot(), before, "{fmt}: log changed fixture state");
        }
    }
    for option in ["--max-count=0", "--max-count=21"] {
        let result = invoke(native, &linked, &["log", "--oneline", "--decorate", option]);
        assert!(!result.status.success() && result.stdout.is_empty(), "{fmt}: {result:?}");
        assert_eq!(snapshot(), before, "{fmt}: refused log changed fixture state");
    }
    println!("PASS {fmt}: four bounded decorated log comparisons and two empty-output refusals");
}

fn worktree_list_fixture(stock: &Path, native: &Path, root: &Path, fmt: &str) {
    let primary = root.join(fmt);
    let fixture = root.join(format!("{fmt} linked checkouts"));
    fs::create_dir(&primary).unwrap();
    fs::create_dir(&fixture).unwrap();
    let git = |args: &[&str]| ok(run(stock, &primary, args, root));
    let args = ["worktree", "list", "--porcelain"];
    let compare = |path: &Path| {
        let stock_rows = ok(run(stock, path, &args, root));
        assert_eq!(ok(run(native, path, &args, root)), stock_rows);
        String::from_utf8(stock_rows).unwrap()
    };
    git(&["init", "-b", "main", &format!("--object-format={fmt}")]);
    assert!(compare(&primary).contains("\nbranch refs/heads/main\n\n"));
    fs::write(primary.join("tracked.txt"), b"original\n").unwrap();
    git(&["add", "tracked.txt"]);
    git(&[
        "-c",
        "user.name=Fixture",
        "-c",
        "user.email=fixture@example.invalid",
        "commit",
        "--no-gpg-sign",
        "-m",
        "disposable root",
    ]);
    let detached = fixture.join("A checkout");
    let moved = fixture.join("Y moved");
    let linked = fixture.join("z linked");
    let missing = fixture.join("m missing");
    let unborn = fixture.join("B unborn");
    let relocated = fixture.join("m relocated");
    git(&["worktree", "add", "--detach", detached.to_str().unwrap()]);
    git(&[
        "worktree",
        "move",
        detached.to_str().unwrap(),
        moved.to_str().unwrap(),
    ]);
    git(&["worktree", "add", "-b", "side", linked.to_str().unwrap()]);
    git(&["worktree", "add", "-b", "lost", missing.to_str().unwrap()]);
    git(&[
        "worktree",
        "add",
        "--orphan",
        "-b",
        "future",
        unborn.to_str().unwrap(),
    ]);
    git(&[
        "worktree",
        "lock",
        "--reason",
        "owner fixture",
        linked.to_str().unwrap(),
    ]);
    git(&["pack-refs", "--all"]);
    let linked_marker = fs::read(linked.join(".git")).unwrap();
    let admin = |marker: &[u8]| {
        std::path::PathBuf::from(
            std::str::from_utf8(marker)
                .unwrap()
                .trim()
                .strip_prefix("gitdir: ")
                .unwrap(),
        )
    };
    let private = admin(&linked_marker);
    let missing_admin = admin(&fs::read(missing.join(".git")).unwrap());
    let stable_paths = [
        primary.join(".git/HEAD"),
        primary.join(".git/index"),
        primary.join(".git/packed-refs"),
        private.join("HEAD"),
        private.join("index"),
        private.join("locked"),
        missing_admin.join("HEAD"),
        missing_admin.join("gitdir"),
        missing_admin.join("index"),
    ];
    let stable_bytes: Vec<_> = stable_paths
        .iter()
        .map(|path| fs::read(path).unwrap())
        .collect();
    fs::write(linked.join("tracked.txt"), b"pending edit\n").unwrap();
    let live = compare(&primary);
    assert_eq!(compare(&moved), live);
    assert!(live.contains("\ndetached\n\n"));
    let zero = "0".repeat(if fmt == "sha1" { 40 } else { 64 });
    assert!(live.contains(&format!("\nHEAD {zero}\nbranch refs/heads/future\n\n")));
    assert!(live.contains("\nlocked owner fixture\n\n"));
    assert!(!live.contains("\nprunable "));
    fs::rename(&missing, &relocated).unwrap();
    let vanished = compare(&linked);
    assert!(vanished.contains(
        "\nbranch refs/heads/lost\nprunable gitdir file points to non-existent location\n\n"
    ));
    fs::create_dir(&missing).unwrap();
    assert_eq!(compare(&primary), vanished);
    assert!(!missing.join(".git").exists());
    for (path, before) in stable_paths.iter().zip(&stable_bytes) {
        assert_eq!(&fs::read(path).unwrap(), before);
    }
    assert_eq!(
        fs::read(linked.join("tracked.txt")).unwrap(),
        b"pending edit\n"
    );
    assert_eq!(
        fs::read(primary.join("tracked.txt")).unwrap(),
        b"original\n"
    );
    fs::write(missing.join(".git"), &linked_marker).unwrap();
    let refused = run(native, &primary, &args, root);
    assert!(!refused.status.success() && refused.stdout.is_empty());
    assert_eq!(fs::read(missing.join(".git")).unwrap(), linked_marker);
    assert_eq!(
        fs::read(missing_admin.join("gitdir")).unwrap(),
        stable_bytes[7]
    );
    println!(
        "PASS {fmt}: primary, linked, detached, packed branches, locked, prunable, reciprocal refusal and no writes"
    );
}

fn rev_parse_head_fixture(stock: &Path, native: &Path, root: &Path, fmt: &str) {
    let primary = root.join(format!("{fmt} primary"));
    let linked = root.join(format!("{fmt} linked"));
    let detached = root.join(format!("{fmt} detached"));
    fs::create_dir(&primary).unwrap();
    let git = |args: &[&str]| ok(run(stock, &primary, args, root));
    git(&["init", "-b", "main", &format!("--object-format={fmt}")]);
    let commit = |bytes: &[u8]| {
        fs::write(primary.join("tracked.txt"), bytes).unwrap();
        git(&["add", "tracked.txt"]);
        git(&[
            "-c", "user.name=Fixture", "-c", "user.email=fixture@example.invalid",
            "commit", "--no-gpg-sign", "-m", "disposable commit",
        ]);
    };
    commit(b"linked base\n");
    git(&["worktree", "add", "-b", "side", linked.to_str().unwrap()]);
    commit(b"primary advances\n");
    git(&["worktree", "add", "--detach", detached.to_str().unwrap()]);
    git(&["pack-refs", "--all"]);

    let admin = |checkout: &Path| {
        let marker = fs::read_to_string(checkout.join(".git")).unwrap();
        std::path::PathBuf::from(marker.trim().strip_prefix("gitdir: ").unwrap())
    };
    let linked_admin = admin(&linked);
    let detached_admin = admin(&detached);
    fs::write(linked.join("tracked.txt"), b"pending linked edit\n").unwrap();
    let stable_paths = [
        primary.join(".git/HEAD"),
        primary.join(".git/index"),
        primary.join(".git/packed-refs"),
        linked_admin.join("HEAD"),
        linked_admin.join("index"),
        linked.join("tracked.txt"),
        detached_admin.join("HEAD"),
        detached_admin.join("index"),
    ];
    let stable_bytes: Vec<_> = stable_paths.iter().map(|path| fs::read(path).unwrap()).collect();

    let compare = |checkout: &Path| {
        let args = ["rev-parse", "HEAD"];
        let expected = ok(run(stock, checkout, &args, root));
        assert_eq!(ok(run(native, checkout, &args, root)), expected);
        assert_eq!(
            ok(run(native, checkout, &["rev-parse", "--verify", "HEAD"], root)),
            expected
        );
        expected
    };
    let primary_head = compare(&primary);
    assert_ne!(compare(&linked), primary_head);
    assert_eq!(compare(&detached), primary_head);
    for (path, before) in stable_paths.iter().zip(&stable_bytes) {
        assert_eq!(&fs::read(path).unwrap(), before);
    }
    assert!(!linked_admin.join("index.lock").exists());
    println!("{fmt}: primary, packed linked branch and detached HEAD match stock Git");
}

fn linked_show_fixture(stock: &Path, native: &Path, root: &Path, fmt: &str) {
    let primary = root.join(format!("{fmt} primary"));
    let linked = root.join(format!("{fmt} linked"));
    fs::create_dir(&primary).unwrap();
    let git = |args: &[&str]| ok(run(stock, &primary, args, root));
    git(&["init", "-b", "main", &format!("--object-format={fmt}")]);
    git(&["config", "core.autocrlf", "false"]);
    let path = "docs/keys/mrml-ssh-allowed-signers";
    fs::create_dir_all(primary.join("docs/keys")).unwrap();
    let commit = |bytes: &[u8]| {
        fs::write(primary.join(path), bytes).unwrap();
        git(&["add", "--", path]);
        git(&[
            "-c",
            "user.name=Fixture",
            "-c",
            "user.email=fixture@example.invalid",
            "commit",
            "--no-gpg-sign",
            "-m",
            "disposable commit",
        ]);
    };
    let old = b"fixture-only signers\r\n";
    let new = b"new fixture-only signers\n";
    commit(old);
    git(&["worktree", "add", "-b", "side", linked.to_str().unwrap()]);
    commit(new);
    let tip = String::from_utf8(git(&["rev-parse", "HEAD"])).unwrap();
    fs::write(linked.join(path), b"uncommitted fixture edit").unwrap();

    let marker = fs::read_to_string(linked.join(".git")).unwrap();
    let admin = Path::new(marker.trim().strip_prefix("gitdir: ").unwrap());
    let stable = [
        primary.join(".git/HEAD"),
        primary.join(".git/index"),
        admin.join("HEAD"),
        admin.join("index"),
        linked.join(path),
    ];
    let before: Vec<_> = stable.iter().map(|file| fs::read(file).unwrap()).collect();

    for (checkout, revision, bytes) in [
        (primary.as_path(), tip.trim(), new.as_slice()),
        (linked.as_path(), tip.trim(), new.as_slice()),
        (linked.as_path(), "HEAD", old.as_slice()),
    ] {
        let arg = format!("{revision}:{path}");
        assert_eq!(ok(run(stock, checkout, &["show", &arg], root)), bytes);
        assert_eq!(ok(run(native, checkout, &["show", &arg], root)), bytes);
    }
    for arg in ["HEAD:docs", "HEAD:docs/keys/missing", "HEAD:../missing"] {
        let result = run(native, &linked, &["show", arg], root);
        assert!(!result.status.success() && result.stdout.is_empty());
    }
    for (file, bytes) in stable.iter().zip(&before) {
        assert_eq!(&fs::read(file).unwrap(), bytes);
    }
    assert!(!admin.join("index.lock").exists());
    println!("{fmt}: linked show matches stock Git and preserves checkout bytes");
}

fn linked_count_fixture(stock: &Path, native: &Path, root: &Path, fmt: &str) {
    let primary = root.join(format!("{fmt} primary"));
    let linked = root.join(format!("{fmt} linked"));
    fs::create_dir(&primary).unwrap();
    let git = |cwd: &Path, args: &[&str]| ok(run(stock, cwd, args, root));
    git(&primary, &["init", "-b", "main", &format!("--object-format={fmt}")]);
    git(&primary, &["config", "user.name", "Fixture"]);
    git(&primary, &["config", "user.email", "fixture@example.invalid"]);
    let commit = |cwd: &Path, title: &str| {
        git(cwd, &["commit", "--no-gpg-sign", "--allow-empty", "-m", title]);
    };
    fs::write(primary.join("tracked.txt"), b"base\n").unwrap();
    git(&primary, &["add", "tracked.txt"]);
    commit(&primary, "root");
    git(&primary, &["worktree", "add", "-b", "side", linked.to_str().unwrap()]);
    commit(&primary, "primary child");
    commit(&linked, "linked child");
    git(&linked, &["merge", "--no-ff", "-m", "merge main", "main"]);
    git(&primary, &["pack-refs", "--all"]);
    git(&primary, &["repack", "-ad"]);
    fs::write(linked.join("tracked.txt"), b"pending linked edit\n").unwrap();

    let tip = String::from_utf8(git(&linked, &["rev-parse", "HEAD"])).unwrap();
    let marker = fs::read_to_string(linked.join(".git")).unwrap();
    let admin = Path::new(marker.trim().strip_prefix("gitdir: ").unwrap());
    let stable = [
        primary.join(".git/HEAD"),
        primary.join(".git/index"),
        primary.join(".git/packed-refs"),
        admin.join("HEAD"),
        admin.join("index"),
        linked.join("tracked.txt"),
    ];
    let before: Vec<_> = stable.iter().map(|file| fs::read(file).unwrap()).collect();

    for (checkout, revision, bytes) in [
        (primary.as_path(), "HEAD", b"2\n"),
        (linked.as_path(), tip.trim(), b"4\n"),
        (linked.as_path(), "HEAD", b"4\n"),
    ] {
        let args = ["rev-list", "--count", revision];
        assert_eq!(git(checkout, &args), bytes);
        assert_eq!(ok(run(native, checkout, &args, root)), bytes);
    }

    let shallow = primary.join(".git/shallow");
    fs::write(&shallow, &tip).unwrap();
    let result = run(native, &linked, &["rev-list", "--count", tip.trim()], root);
    assert!(!result.status.success() && result.stdout.is_empty());
    assert!(String::from_utf8_lossy(&result.stderr).contains("count requires complete history"));
    assert_eq!(fs::read_to_string(shallow).unwrap(), tip);
    for (file, bytes) in stable.iter().zip(&before) {
        assert_eq!(&fs::read(file).unwrap(), bytes);
    }
    assert!(!admin.join("index.lock").exists());
    println!("{fmt}: linked merge count matches stock Git and shared shallow state is refused");
}
