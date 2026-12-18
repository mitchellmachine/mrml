//! Compile with rustc and pass absolute stock Git, MRML Git and new scratch paths.
use std::{
    env, fs,
    path::Path,
    process::{Command, Output},
};

#[path = "ref-inventory-record.rs"]
mod ref_inventory_record;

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

fn show_changed_names_fixture(stock: &Path, native: &Path, root: &Path, format: &str, mode: &str) {
    let compare_names = mode == "--diff-two-commit-names";
    let path_boundary = mode == "--diff-two-commit-literal-boundary";
    let status_path = path_boundary || mode == "--diff-two-commit-literal-status";
    let compare_path = status_path || mode == "--diff-two-commit-literal-path";
    let filter_status = mode == "--diff-two-commit-filter-status";
    let filter_names = mode == "--diff-two-commit-filter-names";
    let compare_commits = compare_names || compare_path || filter_status || filter_names || mode == "--diff-two-commit-status";
    let name_status = mode == "--show-exact-name-status";
    let include_deletion = name_status || compare_commits;
    let scope = root.join(format);
    let primary = scope.join("a");
    let linked = scope.join("b");
    let xdg = scope.join("xdg");
    fs::create_dir_all(primary.join("nested")).unwrap();
    fs::create_dir_all(xdg.join("git")).unwrap();
    let invoke = |exe: &Path, cwd: &Path, args: &[&str]| {
        command(exe, cwd, &scope, args)
            .env("GIT_CONFIG_GLOBAL", if cfg!(windows) { "NUL" } else { "/dev/null" })
            .env("XDG_CONFIG_HOME", &xdg)
            .env("GIT_AUTHOR_NAME", "Disposable Fixture")
            .env("GIT_AUTHOR_EMAIL", "fixture@example.invalid")
            .env("GIT_COMMITTER_NAME", "Disposable Fixture")
            .env("GIT_COMMITTER_EMAIL", "fixture@example.invalid")
            .env("GIT_AUTHOR_DATE", "2026-12-07T12:00:00Z")
            .env("GIT_COMMITTER_DATE", "2026-12-07T12:00:00Z")
            .stdin(std::process::Stdio::null())
            .output().unwrap()
    };
    let git = |args: &[&str]| checked(invoke(stock, &primary, args));
    let id = |args: &[&str]| String::from_utf8(git(args)).unwrap().trim_end().to_owned();
    git(&["init", "-q", "-b", "main", &format!("--object-format={format}")]);
    git(&["config", "--local", "core.autocrlf", "false"]);
    git(&["config", "--local", "core.quotepath", "true"]);
    for path in ["nested/edit.txt", "old name.txt", "stay.txt"] {
        fs::write(primary.join(path), b"base\n").unwrap();
    }
    if include_deletion {
        fs::write(primary.join("b drop.txt"), b"delete only\n").unwrap();
    }
    if path_boundary {
        fs::write(primary.join("nested/shape"), b"file\n").unwrap();
    }
    git(&["add", "--", "."]);
    let initial_tree = id(&["write-tree"]);
    let initial = id(&["-c", "commit.gpgSign=false", "commit-tree", &initial_tree, "-m", "Root"]);
    if mode == "--show-first-parent" {
        let first = id(&["-c", "commit.gpgSign=false", "commit-tree", &initial_tree, "-p", &initial, "-m", "First"]);
        fs::write(primary.join("side.txt"), b"side\n").unwrap();
        git(&["add", "--", "side.txt"]);
        let side_tree = id(&["write-tree"]);
        let side = id(&["-c", "commit.gpgSign=false", "commit-tree", &side_tree, "-p", &initial, "-m", "Side"]);
        git(&["rm", "-q", "-f", "--", "side.txt"]);
        fs::write(primary.join("added file.txt"), b"added\n").unwrap();
        git(&["add", "--", "added file.txt"]);
        let added_tree = id(&["write-tree"]);
        let merge = |tree: &str, message: &str| id(&[
            "-c", "commit.gpgSign=false", "commit-tree", tree, "-p", &first, "-p", &side, "-m", message,
        ]);
        let unchanged = merge(&initial_tree, "Keep first");
        let added = merge(&added_tree, "Add text");
        git(&["update-ref", "refs/heads/main", &added]);
        git(&["worktree", "add", "-q", "--detach", linked.to_str().unwrap(), &added]);
        let before = ref_inventory_snapshot(&scope);
        for (view, flag, expected) in [
            ("--name-only", None, b"added file.txt\n".as_slice()),
            ("--name-only", Some("-z"), b"added file.txt\0".as_slice()),
            ("--name-status", None, b"A\tadded file.txt\n".as_slice()),
            ("--name-status", Some("-z"), b"A\0added file.txt\0".as_slice()),
        ] {
            for (cwd, commit, expected) in [(&primary, &unchanged, &[][..]), (&linked, &added, expected)] {
                let mut args = vec!["show", view, "--format=", "--no-renames", "--diff-merges=first-parent"];
                args.extend(flag);
                args.push(commit);
                for exe in [stock, native] {
                    let out = invoke(exe, cwd, &args);
                    assert!(out.status.success() && out.stderr.is_empty(), "{format}: {out:?}");
                    assert_eq!(out.stdout, expected, "{format}: {exe:?} {args:?}");
                    assert_eq!(ref_inventory_snapshot(&scope), before, "{format}: query changed the fixture");
                }
            }
        }
        for args in [
            &["show", "--name-only", "--format=", "--no-renames", added.as_str()][..],
            &["show", "--name-status", "--format=", "--find-renames=100%", added.as_str()][..],
            &["show", "--name-status", "--format=", "--no-renames", "--first-parent", added.as_str()][..],
            &["show", "--name-status", "--format=", "--no-renames", "--diff-merges=first-parent", first.as_str()][..],
        ] {
            let out = invoke(native, &linked, args);
            assert!(!out.status.success() && out.stdout.is_empty(), "{format}: {out:?}");
            assert_eq!(ref_inventory_snapshot(&scope), before, "{format}: refusal changed the fixture");
        }
        println!("{format}: eight first-parent merge comparisons and four refusals passed");
        return;
    }
    git(&["update-ref", "refs/heads/main", &initial]);
    git(&["mv", "--", "old name.txt", "z new.txt"]);
    if include_deletion {
        git(&["rm", "--", "b drop.txt"]);
    }
    fs::write(primary.join("nested/edit.txt"), b"edited\n").unwrap();
    fs::write(primary.join("café.txt"), b"added\n").unwrap();
    git(&["add", "--", "nested/edit.txt", "café.txt"]);
    if compare_path {
        fs::write(primary.join("nested/café.txt"), b"nested addition\n").unwrap();
        git(&["add", "--", "nested/café.txt"]);
    }
    if path_boundary {
        git(&["rm", "--", "nested/shape"]);
        fs::create_dir(primary.join("nested/shape")).unwrap();
        fs::write(primary.join("nested/shape/child.txt"), b"child\n").unwrap();
        fs::write(primary.join("nested/shape-sibling.txt"), b"sibling\n").unwrap();
        git(&["add", "--", "nested/shape", "nested/shape-sibling.txt"]);
    }
    let child_tree = id(&["write-tree"]);
    let child = id(&[
        "-c", "commit.gpgSign=false", "commit-tree", &child_tree, "-p", &initial, "-m", "Changes",
    ]);
    let unchanged = id(&[
        "-c", "commit.gpgSign=false", "commit-tree", &child_tree, "-p", &child, "-m", "No paths",
    ]);
    git(&["update-ref", "refs/heads/main", &child]);
    git(&["worktree", "add", "-q", "--detach", linked.to_str().unwrap(), &child]);
    fs::write(primary.join("stay.txt"), b"staged only\n").unwrap();
    git(&["add", "--", "stay.txt"]);
    fs::write(linked.join("stay.txt"), b"worktree only\n").unwrap();

    let pointer = fs::read_to_string(linked.join(".git")).unwrap();
    let admin = Path::new(pointer.trim_end().strip_prefix("gitdir: ").unwrap());
    let files = [
        primary.join(".git/HEAD"), primary.join(".git/index"), primary.join(".git/config"),
        primary.join(".git/refs/heads/main"), linked.join(".git"), admin.join("HEAD"),
        admin.join("index"), primary.join("stay.txt"), linked.join("stay.txt"),
    ];
    let snapshot = || files.iter().map(|path| fs::read(path).unwrap()).collect::<Vec<_>>();
    let before = snapshot();
    if path_boundary {
        let nested = linked.join("nested");
        let before = ref_inventory_snapshot(&scope);
        for (cwd, path, nul, expected) in [
            (&primary, "nested/shape/", false, "A\tnested/shape/child.txt\n"),
            (&nested, "shape", true, "D\0nested/shape\0A\0nested/shape/child.txt\0"),
            (&nested, "shap", false, ""),
        ] {
            let mut args = vec!["diff", "--name-status", "--no-renames"];
            if nul {
                args.push("-z");
            }
            args.extend([initial.as_str(), unchanged.as_str(), "--", path]);
            for exe in [stock, native] {
                let result = invoke(exe, cwd, &args);
                assert!(result.status.success() && result.stderr.is_empty(), "{format}: {result:?}");
                assert_eq!(result.stdout, expected.as_bytes(), "{format}: {exe:?} {args:?}");
                assert_eq!(ref_inventory_snapshot(&scope), before, "{format}: fixture changed");
            }
        }
        println!("{format}: three literal file/directory boundary comparisons passed");
        return;
    }
    if compare_path {
        let nested = linked.join("nested");
        let name_cases = [
            (&primary, &initial, &unchanged, "nested/", false, "\"nested/caf\\303\\251.txt\"\nnested/edit.txt\n"),
            (&nested, &unchanged, &initial, "café.txt", true, "nested/café.txt\0"),
            (&primary, &initial, &unchanged, "nested/missing.txt", false, ""),
            (&nested, &child, &unchanged, "café.txt", true, ""),
        ];
        let status_cases = [
            (&primary, &initial, &unchanged, "nested/", false, "A\t\"nested/caf\\303\\251.txt\"\nM\tnested/edit.txt\n"),
            (&nested, &initial, &unchanged, "café.txt", false, "A\t\"nested/caf\\303\\251.txt\"\n"),
            (&nested, &unchanged, &initial, "café.txt", true, "D\0nested/café.txt\0"),
            (&primary, &initial, &unchanged, "nested/missing.txt", false, ""),
            (&nested, &child, &unchanged, "café.txt", true, ""),
        ];
        let (view, cases) = if status_path {
            ("--name-status", &status_cases[..])
        } else {
            ("--name-only", &name_cases[..])
        };
        for &(cwd, from, to, path, nul, expected) in cases {
            let mut args = vec!["diff", view, "--no-renames"];
            if nul {
                args.push("-z");
            }
            args.extend([from.as_str(), to.as_str(), "--", path]);
            for exe in [stock, native] {
                let result = invoke(exe, cwd, &args);
                assert!(result.status.success() && result.stderr.is_empty(), "{format}: {result:?}");
                assert_eq!(result.stdout, expected.as_bytes(), "{format}: {exe:?} {args:?}");
                assert_eq!(snapshot(), before, "{format}: comparison changed fixture state");
            }
        }
        for args in [
            &["diff", view, "--no-renames", &initial, &child, "--", "nested/*.txt"][..],
            &["diff", view, "--no-renames", &initial, &child, "--", "../stay.txt"][..],
            &["diff", view, "--no-renames", &initial, &child, "--", "nested", "stay.txt"][..],
        ] {
            let result = invoke(native, &linked, args);
            assert!(!result.status.success() && result.stdout.is_empty(), "{format}: {result:?}");
            assert_eq!(snapshot(), before, "{format}: refusal changed fixture state");
        }
        println!("{format}: {} literal {view} comparison cases and three refusals passed", cases.len());
        return;
    }
    if filter_names {
        let nested = linked.join("nested");
        let before = ref_inventory_snapshot(&scope);
        for (cwd, from, to, filter, nul, expected) in [
            (&primary, &initial, &unchanged, "--diff-filter=AM", false, "\"caf\\303\\251.txt\"\nnested/edit.txt\nz new.txt\n"),
            (&nested, &unchanged, &initial, "--diff-filter=D", true, "café.txt\0z new.txt\0"),
            (&nested, &child, &unchanged, "--diff-filter=ADM", true, ""),
        ] {
            let mut args = vec!["diff", "--name-only", "--no-renames", filter];
            if nul {
                args.push("-z");
            }
            args.extend([from.as_str(), to.as_str()]);
            for exe in [stock, native] {
                let out = invoke(exe, cwd, &args);
                assert!(out.status.success() && out.stderr.is_empty(), "{format}: {args:?} {out:?}");
                assert_eq!(out.stdout, expected.as_bytes(), "{format}: {exe:?} {args:?}");
                assert_eq!(ref_inventory_snapshot(&scope), before);
            }
        }
        let args = ["diff", "--name-only", "--no-renames", "--diff-filter=d", &initial, &child];
        let out = invoke(native, &linked, &args);
        assert!(!out.status.success() && out.stdout.is_empty(), "{format}: {out:?}");
        assert_eq!(ref_inventory_snapshot(&scope), before);
        println!("{format}: 3 filtered name-only comparisons and 1 refusal; fixture unchanged");
        return;
    }
    if filter_status {
        let nested = linked.join("nested");
        let before = ref_inventory_snapshot(&scope);
        for (cwd, from, to, filter, nul, expected) in [
            (&primary, &initial, &unchanged, Some("A"), false, "A\t\"caf\\303\\251.txt\"\nA\tz new.txt\n"),
            (&nested, &initial, &unchanged, Some("DM"), true, "D\0b drop.txt\0M\0nested/edit.txt\0D\0old name.txt\0"),
            (&nested, &unchanged, &initial, Some("D"), true, "D\0café.txt\0D\0z new.txt\0"),
            (&primary, &initial, &unchanged, Some("MA"), false,
                "A\t\"caf\\303\\251.txt\"\nM\tnested/edit.txt\nA\tz new.txt\n"),
            (&primary, &initial, &unchanged, Some("DD"), false, "D\tb drop.txt\nD\told name.txt\n"),
            (&nested, &child, &unchanged, Some("ADM"), true, ""),
            (&primary, &initial, &unchanged, None, false,
                "D\tb drop.txt\nA\t\"caf\\303\\251.txt\"\nM\tnested/edit.txt\nD\told name.txt\nA\tz new.txt\n"),
        ] {
            let flag = filter.map(|value| format!("--diff-filter={value}"));
            let mut args = vec!["diff", "--name-status", "--no-renames"];
            args.extend(flag.as_deref());
            if nul {
                args.push("-z");
            }
            args.extend([from.as_str(), to.as_str()]);
            for exe in [stock, native] {
                let out = invoke(exe, cwd, &args);
                assert!(out.status.success() && out.stderr.is_empty(), "{format}: {args:?} {out:?}");
                assert_eq!(out.stdout, expected.as_bytes(), "{format}: {exe:?} {args:?}");
                assert_eq!(ref_inventory_snapshot(&scope), before);
            }
        }
        for args in [
            &["diff", "--name-status", "--no-renames", "--diff-filter=", &initial, &child][..],
            &["diff", "--name-status", "--no-renames", "--diff-filter=d", &initial, &child][..],
            &["diff", "--name-status", "--no-renames", "--diff-filter=A*", &initial, &child][..],
            &["diff", "--name-status", "--no-renames", "--diff-filter=A", "HEAD", &child][..],
            &["diff", "--name-status", "--no-renames", "--diff-filter=A", &initial, &child, "--", "nested"][..],
        ] {
            let out = invoke(native, &linked, args);
            assert!(!out.status.success() && out.stdout.is_empty(), "{format}: {args:?} {out:?}");
            assert_eq!(ref_inventory_snapshot(&scope), before);
        }
        println!("{format}: 7 filtered name-status stock comparisons including one unfiltered control; 5 empty-output refusals; fixture paths and bytes unchanged");
        return;
    }
    if compare_commits {
        let nested = linked.join("nested");
        let status_cases = [
            (&primary, &initial, &unchanged, false,
                "D\tb drop.txt\nA\t\"caf\\303\\251.txt\"\nM\tnested/edit.txt\nD\told name.txt\nA\tz new.txt\n"),
            (&nested, &unchanged, &initial, true,
                "A\0b drop.txt\0D\0café.txt\0M\0nested/edit.txt\0A\0old name.txt\0D\0z new.txt\0"),
            (&nested, &child, &unchanged, true, ""),
        ];
        let name_cases = [
            (&primary, &initial, &unchanged, false,
                "b drop.txt\n\"caf\\303\\251.txt\"\nnested/edit.txt\nold name.txt\nz new.txt\n"),
            (&nested, &unchanged, &initial, true,
                "b drop.txt\0café.txt\0nested/edit.txt\0old name.txt\0z new.txt\0"),
            (&primary, &child, &unchanged, false, ""),
            (&nested, &child, &unchanged, true, ""),
        ];
        let (view, cases) = if compare_names {
            ("--name-only", &name_cases[..])
        } else {
            ("--name-status", &status_cases[..])
        };
        let prefix = ["diff", view, "--no-renames"];
        for &(cwd, from, to, nul, expected) in cases {
            let mut args = prefix.to_vec();
            if nul {
                args.push("-z");
            }
            args.extend([from.as_str(), to.as_str()]);
            for exe in [stock, native] {
                let result = invoke(exe, cwd, &args);
                assert!(result.status.success() && result.stderr.is_empty(), "{format}: {result:?}");
                assert_eq!(result.stdout, expected.as_bytes(), "{format}: {exe:?} {args:?}");
                assert_eq!(snapshot(), before, "{format}: comparison changed fixture state");
            }
        }
        let refused = invoke(native, &linked, &["diff", view, "--no-renames", "HEAD", &child]);
        assert!(!refused.status.success() && refused.stdout.is_empty(), "{format}: {refused:?}");
        assert_eq!(snapshot(), before, "{format}: refused comparison changed fixture state");
        if compare_names {
            let refused = invoke(native, &linked, &["diff", view, &initial, &child]);
            assert!(!refused.status.success() && refused.stdout.is_empty(), "{format}: {refused:?}");
            assert_eq!(snapshot(), before, "{format}: refused comparison changed fixture state");
            println!("{format}: four two-commit name-only comparisons and two refusals passed");
        } else {
            println!("{format}: three two-commit name-status comparisons and one exact-ID refusal passed");
        }
        return;
    }
    let (prefix, cases) = if name_status {
        (["show", "--name-status", "--format=", "--find-renames=100%"], [
            (&primary, &initial, false, "A\tb drop.txt\nA\tnested/edit.txt\nA\told name.txt\nA\tstay.txt\n"),
            (&linked, &child, false, "D\tb drop.txt\nA\t\"caf\\303\\251.txt\"\nM\tnested/edit.txt\nR100\told name.txt\tz new.txt\n"),
            (&linked, &child, true, "D\0b drop.txt\0A\0café.txt\0M\0nested/edit.txt\0R100\0old name.txt\0z new.txt\0"),
            (&linked, &unchanged, false, ""),
        ])
    } else {
        (["show", "--name-only", "--format=", "--no-renames"], [
            (&primary, &initial, false, "nested/edit.txt\nold name.txt\nstay.txt\n"),
            (&linked, &child, false, "\"caf\\303\\251.txt\"\nnested/edit.txt\nold name.txt\nz new.txt\n"),
            (&linked, &child, true, "café.txt\0nested/edit.txt\0old name.txt\0z new.txt\0"),
            (&linked, &unchanged, false, ""),
        ])
    };
    for (cwd, commit, nul, wanted) in cases {
        let mut args = prefix.to_vec();
        if nul {
            args.push("-z");
        }
        args.push(commit);
        for exe in [stock, native] {
            let result = invoke(exe, cwd, &args);
            assert!(result.status.success() && result.stderr.is_empty(), "{format}: {result:?}");
            assert_eq!(result.stdout, wanted.as_bytes(), "{format}: {exe:?} {args:?}");
            assert_eq!(snapshot(), before, "{format}: show changed fixture state");
        }
    }
    let mut refused_args = prefix.to_vec();
    refused_args.push("HEAD");
    let refused = invoke(native, &linked, &refused_args);
    assert!(!refused.status.success() && refused.stdout.is_empty(), "{format}: {refused:?}");
    assert_eq!(snapshot(), before, "{format}: refused show changed fixture state");
    if name_status {
        let refused = invoke(native, &linked, &["show", "--name-status", "--format=", "--find-renames=90%", &child]);
        assert!(!refused.status.success() && refused.stdout.is_empty(), "{format}: {refused:?}");
        assert_eq!(snapshot(), before, "{format}: refused threshold changed fixture state");
        println!("{format}: four exact commit name-status comparisons and two refusals passed");
    } else {
        println!("{format}: four committed name-list comparisons and one exact-ID refusal passed");
    }
}

fn staged_numstat_text_fixture(stock: &Path, native: &Path, root: &Path, format: &str) {
    let repo = root.join("primary");
    let oracle = root.join("temp/numstat-text.index");
    let index = repo.join(".git/index");
    fs::create_dir(&repo).unwrap();
    let git = |args: &[&str]| checked(run(stock, &repo, root, args));
    git(&["init", "-q", "-b", "main", &format!("--object-format={format}")]);
    git(&["config", "--local", "--no-includes", "core.autocrlf", "false"]);
    fs::write(repo.join("binary-edited.bin"), b"\0old").unwrap();
    fs::write(repo.join("binary-removed.bin"), b"\0removed").unwrap();
    fs::write(repo.join("text edited.txt"), b"keep\nold\ntail\n").unwrap();
    fs::write(repo.join("text removed.txt"), b"one\ntwo\n").unwrap();
    git(&["add", "--", "."]);
    checked(command(stock, &repo, root, &["commit", "-qm", "Staged numstat fixture"])
        .env("GIT_AUTHOR_NAME", "Numstat Fixture")
        .env("GIT_AUTHOR_EMAIL", "fixture@example.invalid")
        .env("GIT_COMMITTER_NAME", "Numstat Fixture")
        .env("GIT_COMMITTER_EMAIL", "fixture@example.invalid")
        .env("GIT_AUTHOR_DATE", "2001-02-03T04:05:06Z")
        .env("GIT_COMMITTER_DATE", "2001-02-03T04:05:06Z")
        .output().unwrap());

    let compare = |args: &[&str], expected: &[u8]| {
        let before = ref_inventory_snapshot(&repo);
        fs::copy(&index, &oracle).unwrap();
        let stock_result = command(stock, &repo, root, args)
            .env("GIT_INDEX_FILE", &oracle)
            .output().unwrap();
        let native_result = run(native, &repo, root, args);
        for result in [stock_result, native_result] {
            assert!(result.status.success(), "{format} {args:?}: {result:?}");
            assert!(result.stderr.is_empty(), "{format} {args:?}: {result:?}");
            assert_eq!(result.stdout, expected, "{format} {args:?}");
        }
        assert_eq!(ref_inventory_snapshot(&repo), before);
    };
    let args = ["diff", "--cached", "--numstat", "--no-renames"];
    compare(&args, b"");

    fs::write(repo.join("binary-added.bin"), b"\0added").unwrap();
    fs::write(repo.join("binary-edited.bin"), b"\0new").unwrap();
    fs::remove_file(repo.join("binary-removed.bin")).unwrap();
    fs::write(repo.join("text added.txt"), b"added one\nadded two\n").unwrap();
    fs::write(repo.join("text edited.txt"), b"keep\nnew\nextra\ntail\n").unwrap();
    fs::remove_file(repo.join("text removed.txt")).unwrap();
    git(&["add", "-A"]);
    let expected = b"-\t-\tbinary-added.bin\n-\t-\tbinary-edited.bin\n-\t-\tbinary-removed.bin\n2\t0\ttext added.txt\n2\t1\ttext edited.txt\n0\t2\ttext removed.txt\n";
    compare(&args, expected);

    fs::write(repo.join("text edited.txt"), b"\0unstaged binary").unwrap();
    fs::write(repo.join("binary-edited.bin"), b"unstaged text\n").unwrap();
    fs::write(repo.join("unstaged.txt"), b"untracked\n").unwrap();
    compare(&args, expected);
    compare(
        &["diff", "--staged", "--numstat", "--no-renames", "--", "text edited.txt"],
        b"2\t1\ttext edited.txt\n",
    );
    let nul: Vec<_> = expected.iter().map(|&byte| if byte == b'\n' { 0 } else { byte }).collect();
    compare(&["diff", "--cached", "--numstat", "--no-renames", "-z"], &nul);

    fs::write(repo.join("text renamed.txt"), b"one\ntwo\n").unwrap();
    git(&["add", "--", "text renamed.txt"]);
    let exact = ["diff", "--cached", "--numstat", "--find-renames=100%"];
    let pair = ["diff", "--cached", "--numstat", "--find-renames=100%", "--",
        "text removed.txt", "text renamed.txt"];
    let renamed = b"0\t0\ttext removed.txt => text renamed.txt\n";
    compare(&pair, renamed);

    fs::write(repo.join("text renamed.txt"), b"\0unstaged rename destination").unwrap();
    compare(&pair, renamed);
    compare(
        &exact,
        b"-\t-\tbinary-added.bin\n-\t-\tbinary-edited.bin\n-\t-\tbinary-removed.bin\n2\t0\ttext added.txt\n2\t1\ttext edited.txt\n0\t0\ttext removed.txt => text renamed.txt\n",
    );
    println!("{format}: staged numstat matched stock Git in eight comparisons; checkout unchanged");
}

fn staged_numstat_nul_fixture(stock: &Path, native: &Path, root: &Path, format: &str) {
    let primary = root.join("primary checkout");
    let linked = root.join("linked checkout");
    fs::create_dir(&primary).unwrap();
    let git = |cwd: &Path, args: &[&str]| checked(run(stock, cwd, root, args));
    git(&primary, &["init", "-q", "-b", "main", &format!("--object-format={format}")]);
    git(&primary, &["config", "--local", "--no-includes", "core.autocrlf", "false"]);
    fs::create_dir(primary.join("pick")).unwrap();
    fs::create_dir(primary.join("pick sibling")).unwrap();
    for (name, bytes) in [
        ("pick/cafΓö£ΓîÉ change.txt", &b"old\ncommon\n"[..]),
        ("pick/old text.txt", &b"gone\n"[..]),
        ("pick/drop.bin", &b"old\0binary"[..]),
        ("pick/touch.bin", &b"before\0binary"[..]),
        ("pick sibling/neighbor.txt", &b"neighbor\n"[..]),
        ("primary.txt", &b"primary\n"[..]),
    ] {
        fs::write(primary.join(name), bytes).unwrap();
    }
    git(&primary, &["add", "--", "."]);
    checked(command(stock, &primary, root, &["commit", "-qm", "Path selection fixture"])
        .env("GIT_AUTHOR_NAME", "Disposable Fixture")
        .env("GIT_AUTHOR_EMAIL", "fixture@example.invalid")
        .env("GIT_COMMITTER_NAME", "Disposable Fixture")
        .env("GIT_COMMITTER_EMAIL", "fixture@example.invalid")
        .output().unwrap());
    git(&primary, &["worktree", "add", "-q", "--detach", linked.to_str().unwrap()]);
    fs::write(primary.join("primary.txt"), b"primary\nprimary only\n").unwrap();
    git(&primary, &["add", "--", "primary.txt"]);

    let nested = linked.join("pick");
    fs::write(nested.join("cafΓö£ΓîÉ change.txt"), b"new\ncommon\n").unwrap();
    fs::write(nested.join("--new +.bin"), b"new\0binary").unwrap();
    fs::write(nested.join("new text.txt"), b"added\n").unwrap();
    fs::remove_file(nested.join("old text.txt")).unwrap();
    fs::remove_file(nested.join("drop.bin")).unwrap();
    fs::write(nested.join("touch.bin"), b"after\0binary").unwrap();
    fs::write(linked.join("pick sibling/neighbor.txt"), b"neighbor\nlinked only\n").unwrap();
    git(&linked, &["add", "-A", "--", "pick", "pick sibling"]);

    let marker = fs::read_to_string(linked.join(".git")).unwrap();
    let admin = Path::new(marker.trim_end().strip_prefix("gitdir: ").unwrap());
    assert!(admin.canonicalize().unwrap().starts_with(primary.join(".git").canonicalize().unwrap()));
    let held = [
        primary.join(".git/index"), primary.join(".git/HEAD"), primary.join(".git/refs/heads/main"),
        primary.join(".git/config"), linked.join(".git"), admin.join("HEAD"), admin.join("index"),
    ];
    let snapshot = || held.each_ref().map(|path| fs::read(path).unwrap());
    let before = snapshot();
    assert_ne!(before[0], before[6], "primary and linked indexes must differ");

    let mut comparisons = 0;
    let mut compare = |cwd: &Path, args: &[&str], bytes: &[u8], status: i32| {
        let oracle = root.join("temp/numstat-oracle.index");
        let selected_index = if cwd == &primary { &held[0] } else { &held[6] };
        fs::copy(selected_index, &oracle).unwrap();
        let expected = command(stock, cwd, root, args).env("GIT_INDEX_FILE", oracle).output().unwrap();
        assert_eq!(expected.status.code(), Some(status), "{format} stock {args:?}: {expected:?}");
        assert_eq!(expected.stdout, bytes, "{format} stock {args:?}");
        assert_eq!(snapshot(), before, "{format}: stock changed metadata");
        let actual = run(native, cwd, root, args);
        assert_eq!(actual.status.code(), Some(status), "{format} MRML {args:?}: {actual:?}");
        assert_eq!(actual.stdout, expected.stdout, "{format} MRML {args:?}");
        assert!(actual.stderr.is_empty() && expected.stderr.is_empty());
        assert_eq!(snapshot(), before, "{format}: MRML changed metadata");
        comparisons += 1;
    };
    compare(&nested, &["diff", "--cached", "--numstat", "-z", "--no-renames", "--",
        "cafΓö£ΓîÉ change.txt", "--new +.bin", "new text.txt", "cafΓö£ΓîÉ change.txt"],
        "-\t-\tpick/--new +.bin\x001\t1\tpick/cafΓö£ΓîÉ change.txt\x001\t0\tpick/new text.txt\0".as_bytes(), 0);
    compare(&nested, &["diff", "--cached", "--numstat", "-z", "--no-renames", "--", ".", "."],
        "-\t-\tpick/--new +.bin\x001\t1\tpick/cafΓö£ΓîÉ change.txt\0-\t-\tpick/drop.bin\x001\t0\tpick/new text.txt\x000\t1\tpick/old text.txt\0-\t-\tpick/touch.bin\0".as_bytes(), 0);
    compare(&linked, &["diff", "--cached", "--numstat", "-z", "--no-renames", "--", "pick sibling", "primary.txt"],
        b"1\t0\tpick sibling/neighbor.txt\0", 0);
    compare(&primary, &["diff", "--staged", "--numstat", "-z", "--no-renames", "--", "pick/", "primary.txt"],
        b"1\t0\tprimary.txt\0", 0);
    compare(&linked, &["diff", "--cached", "--numstat", "-z", "--no-renames", "--", "absent"], b"", 0);

    compare(&nested, &["diff", "--cached", "--numstat", "-z", "--find-renames=100%", "--", "new text.txt"],
        b"1\t0\tpick/new text.txt\0", 0);

    let mut refusals = 0;
    let mut refuse = |args: &[&str]| {
        let prior = snapshot();
        let result = run(native, &linked, root, args);
        assert!(!result.status.success() && result.stdout.is_empty(), "{format} {args:?}: {result:?}");
        assert_eq!(snapshot(), prior, "{format}: rejected invocation changed metadata");
        refusals += 1;
    };
    refuse(&["diff", "--cached", "--numstat", "-z", "--no-renames", "--", "pick/*.txt"]);
    for args in [
        &["diff", "--cached", "--numstat"][..],
        &["diff", "--cached", "--numstat", "-z"][..],
        &["diff", "--numstat", "-z", "--no-renames"][..],
        &["diff", "--cached", "--numstat", "-z", "--no-renames", "--shortstat"][..],
        &["diff", "--cached", "--numstat", "-z", "--no-renames", "--find-renames=100%"][..],
    ] {
        refuse(args);
    }
    let all = ["diff", "--cached", "--numstat", "-z", "--no-renames"];
    let oid = String::from_utf8(git(&linked, &["rev-parse", "HEAD:pick/old text.txt"])).unwrap();
    let wrong_type = format!("120000,{},pick/z guarded.txt", oid.trim());
    git(&linked, &["update-index", "--add", "--cacheinfo", &wrong_type]);
    refuse(&all);
    fs::write(admin.join("index"), &before[6]).unwrap();

    for attributes in [linked.join(".gitattributes"), nested.join(".gitattributes")] {
        fs::write(&attributes, b"*.bin diff\n").unwrap();
        refuse(&all);
        fs::remove_file(&attributes).unwrap();
    }

    let unsupported = nested.join("z unsupported.bin");
    let mut late_nul = vec![b'q'; 8000];
    late_nul.push(0);
    for data in [late_nul, vec![0; (256 << 10) + 1]] {
        fs::write(&unsupported, data).unwrap();
        git(&linked, &["add", "--", "pick/z unsupported.bin"]);
        refuse(&all);
        fs::write(admin.join("index"), &before[6]).unwrap();
    }
    fs::remove_file(unsupported).unwrap();
    assert_eq!(snapshot(), before);
    println!("{format} staged numstat pathspec: {comparisons} exact comparisons and {refusals} empty-output refusals");
}

fn staged_summary_fixture(
    stock: &Path, native: &Path, root: &Path, format: &str, integrate: bool, stat_summary: bool,
) {
    let primary = root.join("primary checkout");
    let linked = root.join("linked checkout");
    fs::create_dir(&primary).unwrap();
    let git = |cwd: &Path, args: &[&str]| checked(run(stock, cwd, root, args));
    git(&primary, &["init", "-q", "-b", "main", &format!("--object-format={format}")]);
    git(&primary, &["config", "--local", "--no-includes", "core.autocrlf", "false"]);
    fs::create_dir(primary.join("pick")).unwrap();
    fs::create_dir(primary.join("pick sibling")).unwrap();
    for (name, bytes) in [
        ("pick/cafΓö£ΓîÉ change.txt", &b"old\ncommon\n"[..]),
        ("pick/old text.txt", &b"gone\n"[..]),
        ("pick/drop.bin", &b"old\0binary"[..]),
        ("pick sibling/neighbor.txt", &b"neighbor\n"[..]),
        ("primary.txt", &b"primary\n"[..]),
    ] {
        fs::write(primary.join(name), bytes).unwrap();
    }
    fs::write(primary.join("mode.txt"), b"mode only
").unwrap();
    let graph_long = "graph long ascii report filename with a visible report-tail.txt";
    let graph_cases = [
        ("ga.txt", 0, 140), ("gb.txt", 60, 60), ("gc.txt", 3, 91),
        ("gd.txt", 1, 1), ("ge.txt", 93, 1), ("gf.txt", 0, 1),
        (graph_long, 14, 165),
    ];
    if stat_summary {
        fs::write(primary.join("mode.bin"), b"binary\0mode").unwrap();
        for (path, deleted, _) in graph_cases {
            fs::write(primary.join(path), "old line\n".repeat(deleted)).unwrap();
        }
    }
    git(&primary, &["add", "--", "."]);
    git(&primary, &["update-index", "--chmod=+x", "--", "mode.txt"]);
    checked(command(stock, &primary, root, &["commit", "-qm", "Path selection fixture"])
        .env("GIT_AUTHOR_NAME", "Disposable Fixture")
        .env("GIT_AUTHOR_EMAIL", "fixture@example.invalid")
        .env("GIT_COMMITTER_NAME", "Disposable Fixture")
        .env("GIT_COMMITTER_EMAIL", "fixture@example.invalid")
        .output().unwrap());
    git(&primary, &["worktree", "add", "-q", "--detach", linked.to_str().unwrap()]);
    fs::write(primary.join("primary.txt"), b"primary\nprimary only\n").unwrap();
    fs::write(primary.join("primary added.txt"), b"only primary\n").unwrap();
    git(&primary, &["add", "--", "primary.txt", "primary added.txt"]);

    let nested = linked.join("pick");
    let long_name = "pick/zz very long ascii report filename with a visible report-tail.txt";
    let wide = "pick/\u{4e2d} wide.txt";
    let combining = "pick/e\u{301}.txt";
    let composed = "pick/\u{e9}.txt";
    let literal_quote = "pick/\"quoted\".txt";
    if stat_summary {
        fs::write(linked.join(long_name), b"hidden insertion\n").unwrap();
        for path in [wide, combining, composed] {
            fs::write(linked.join(path), b"new text\n").unwrap();
        }
        if !cfg!(windows) {
            fs::write(linked.join(literal_quote), b"new quoted name\n").unwrap();
        }
    }
    fs::write(nested.join("cafΓö£ΓîÉ change.txt"), b"new\ncommon\n").unwrap();
    fs::write(nested.join("--new +.bin"), b"new\0binary").unwrap();
    fs::write(nested.join("new text.txt"), b"added\n").unwrap();
    fs::remove_file(nested.join("old text.txt")).unwrap();
    fs::remove_file(nested.join("drop.bin")).unwrap();
    fs::write(linked.join("pick sibling/neighbor.txt"), b"neighbor\nlinked only\n").unwrap();
    git(&linked, &["add", "-A", "--", "pick", "pick sibling"]);
    git(&linked, &["update-index", "--chmod=+x", "--", "pick/cafΓö£ΓîÉ change.txt"]);
    git(&linked, &["update-index", "--chmod=-x", "--", "mode.txt"]);
    if stat_summary {
        git(&linked, &["update-index", "--chmod=+x", "--", "mode.bin"]);
        let mut stage = vec!["add", "--"];
        for (path, _, inserted) in graph_cases {
            fs::write(linked.join(path), "new line\n".repeat(inserted)).unwrap();
            stage.push(path);
        }
        git(&linked, &stage);
    }

    let marker = fs::read_to_string(linked.join(".git")).unwrap();
    let admin = Path::new(marker.trim_end().strip_prefix("gitdir: ").unwrap());
    assert!(admin.canonicalize().unwrap().starts_with(primary.join(".git").canonicalize().unwrap()));
    let held = [
        primary.join(".git/index"), primary.join(".git/HEAD"), primary.join(".git/refs/heads/main"),
        primary.join(".git/config"), linked.join(".git"), admin.join("HEAD"), admin.join("index"),
    ];
    let snapshot = || held.each_ref().map(|path| fs::read(path).unwrap());
    let before = snapshot();
    assert_ne!(before[0], before[6], "primary and linked indexes must differ");

    let mut comparisons = 0;
    let mut compare = |cwd: &Path, args: &[&str], bytes: Option<&[u8]>, status: i32| {
        let prior = snapshot();
        let oracle = root.join("temp/summary-oracle.index");
        let selected_index = if cwd == &primary { &held[0] } else { &held[6] };
        fs::copy(selected_index, &oracle).unwrap();
        let expected = command(stock, cwd, root, args).env("GIT_INDEX_FILE", oracle).output().unwrap();
        assert_eq!(expected.status.code(), Some(status), "{format} stock {args:?}: {expected:?}");
        if let Some(bytes) = bytes {
            assert_eq!(expected.stdout, bytes, "{format} stock {args:?}");
        }
        assert_eq!(snapshot(), prior, "{format}: stock changed metadata");
        let actual = run(native, cwd, root, args);
        assert_eq!(actual.status.code(), Some(status), "{format} MRML {args:?}: {actual:?}");
        assert_eq!(actual.stdout, expected.stdout, "{format} MRML {args:?}");
        assert!(actual.stderr.is_empty() && expected.stderr.is_empty());
        assert_eq!(snapshot(), prior, "{format}: MRML changed metadata");
        comparisons += 1;
    };
    if stat_summary {
        let selected = ["mode.txt", "pick/drop.bin", "pick/new text.txt", "pick/old text.txt", long_name];
        let prefix = ["diff", "--cached", "--stat", "--summary", "--no-renames"];
        for (cwd, limits, paths) in [
            (&primary, &[][..], &[][..]),
            (&linked, &[][..], &selected[..4]),
            (&linked, &["--stat-width=40", "--stat-name-width=8", "--stat-count=1"][..], &selected[..]),
            (&linked, &["--stat-name-width=12", "--stat-count=2"][..], &selected[..]),
            (&linked, &["--stat-width=40", "--stat-name-width=12"][..], &[long_name][..]),
            (&linked, &["--stat-width=40"][..], &["mode.txt", "pick/drop.bin"][..]),
            (&nested, &["--stat-count=1"][..], &["missing.txt"][..]),
            (&nested, &[][..], &["new text.txt"][..]),
            (&linked, &[][..], &["mode.bin"][..]),
            (&linked, &["--stat-width=80"][..], &[long_name][..]),
            (&linked, &["--stat-count=1"][..], &["mode.txt", "pick/drop.bin"][..]),
            (&linked, &["--stat", "--summary"][..], &["mode.txt"][..]),
        ] {
            let mut args = prefix.to_vec();
            args.extend(limits);
            args.push("--");
            args.extend(paths);
            compare(cwd, &args, None, 0);
        }
        let mixed = ["ga.txt", "gb.txt", "gc.txt", "gd.txt", "ge.txt", "gf.txt",
            "mode.txt", "mode.bin", "pick/drop.bin"];
        let scaled = ["ga.txt", "gb.txt", "gc.txt", "gd.txt", "ge.txt", "gf.txt", graph_long];
        for (limits, paths) in [
            (&["--stat-width=40"][..], &mixed[..]),
            (&["--stat-width=41"][..], &mixed[..]),
            (&["--stat-width=45"][..], &mixed[..]),
            (&["--stat-width=80"][..], &mixed[..]),
            (&["--stat-width=256"][..], &mixed[..]),
            (&["--stat-width=40", "--stat-name-width=8"][..], &mixed[..]),
            (&["--stat-width=40", "--stat-count=3"][..], &scaled[..]),
            (&["--stat-width=40"][..], &scaled[..]),
            (&["--stat-width=79", "--stat-name-width=30"][..], &scaled[..]),
            (&["--stat-width=120"][..], &scaled[..]),
            (&["--stat-width=256"][..], &scaled[..]),
        ] {
            let mut args = prefix.to_vec();
            args.extend(limits);
            args.push("--");
            args.extend(paths);
            compare(&linked, &args, None, 0);
        }

        let escaped = ["mode.txt", "pick/cafΓö£ΓîÉ change.txt", wide, combining, composed];
        let mut with_limits = prefix.to_vec();
        with_limits.extend(["--stat-width=120", "--stat-name-width=48", "--"]);
        with_limits.extend(escaped);
        compare(&linked, &with_limits, None, 0);
        let mut mixed = prefix.to_vec();
        mixed.extend(["--stat-width=80", "--", "ga.txt", "mode.bin", "pick/drop.bin", wide, combining]);
        compare(&linked, &mixed, None, 0);
        mixed.insert(prefix.len(), "--stat-count=2");
        compare(&linked, &mixed, None, 0);
        for path in [wide, combining, composed] {
            let mut args = prefix.to_vec();
            args.extend(["--stat-width=40", "--", path.strip_prefix("pick/").unwrap()]);
            compare(&nested, &args, None, 0);
        }
        if !cfg!(windows) {
            let mut args = prefix.to_vec();
            args.extend(["--", literal_quote, wide]);
            compare(&linked, &args, None, 0);
        }

        let mut refusals = 0;
        let mut refuse = |flags: &[&str], paths: &[&str]| {
            let prior = snapshot();
            let mut args = prefix.to_vec();
            args.extend(flags);
            args.push("--");
            args.extend(paths);
            let result = run(native, &linked, root, &args);
            assert!(!result.status.success() && result.stdout.is_empty(), "{format} {args:?}: {result:?}");
            assert_eq!(snapshot(), prior);
            refusals += 1;
        };
        for flags in [
            &["--stat-width=39"][..], &["--stat-name-width=5"], &["--stat-count=65"],
            &["--stat-count=+2"], &["--stat-count=1", "--stat-count=2"], &["--stat-width"],
            &["--numstat", "-z"], &["--raw", "--no-abbrev"], &["-z"], &["-M"],
        ] {
            refuse(flags, &["mode.txt"]);
        }
        refuse(&["--stat-name-width=8"], &["mode.txt", wide]);
        refuse(&[], &["../outside"]);
        refuse(&[], &[".git/config"]);
        if cfg!(windows) {
            refuse(&[], &[literal_quote]);
            refuse(&[], &["pick/COM\u{b9}.txt"]);
        }
        git(&linked, &["config", "--local", "--no-includes", "core.quotePath", "false"]);
        refuse(&[], &["mode.txt", wide]);
        fs::write(&held[3], &before[3]).unwrap();
        let result = run(native, &linked, root, &["diff", "--cached", "--stat", "--summary"]);
        assert!(!result.status.success() && result.stdout.is_empty(), "{result:?}");
        refuse(&["--stat-width=40", "--stat-name-width=40"], &[long_name, "pick/drop.bin"]);
        let attributes = linked.join(".gitattributes");
        fs::write(&attributes, b"*.bin -diff\n").unwrap();
        refuse(&[], &selected[..4]);
        assert_eq!(fs::read(&attributes).unwrap(), b"*.bin -diff\n");
        fs::remove_file(attributes).unwrap();
        refuse(&["--stat-width=40"], &[graph_long, "ga.txt", "pick/drop.bin"]);
        let oversized_label = format!("pick/{}.txt", "\u{4e2d}".repeat(32));
        fs::write(linked.join(&oversized_label), b"oversized label\n").unwrap();
        fs::write(nested.join("oversized.bin"), vec![0; (256 << 10) + 1]).unwrap();
        git(&linked, &["add", "--", "pick/oversized.bin", &oversized_label]);
        refuse(&["--stat-width=256", "--stat-count=1"], &["mode.txt", &oversized_label]);
        refuse(&[], &["mode.txt", "pick/oversized.bin"]);
        fs::write(admin.join("index"), &before[6]).unwrap();
        assert_eq!(snapshot(), before);
        refusals += 1;
        println!("{format} staged stat and summary: {comparisons} exact comparisons and {refusals} empty-output refusals");
        return;
    }
    let mut compare = |cwd: &Path, args: &[&str], bytes: &[u8], status| compare(cwd, args, Some(bytes), status);
    if integrate {
        let summary = concat!(
            " create mode 100644 pick/--new +.bin\n",
            " mode change 100644 => 100755 \"pick/caf\\303\\251 change.txt\"\n",
            " delete mode 100644 pick/drop.bin\n",
            " create mode 100644 pick/new text.txt\n",
            " delete mode 100644 pick/old text.txt\n",
        );
        let counts = "-\t-\tpick/--new +.bin\x001\t1\tpick/cafΓö£ΓîÉ change.txt\0-\t-\tpick/drop.bin\x001\t0\tpick/new text.txt\x000\t1\tpick/old text.txt\0";
        let mode = String::from_utf8(git(&linked, &["rev-parse", "HEAD:mode.txt"])).unwrap();
        let mode = mode.trim();
        let raw = format!(":100755 100644 {mode} {mode} M\0mode.txt\0");
        compare(&linked, &["diff", "--cached", "--summary", "--summary", "--no-renames",
            "--no-renames", "--", "pick/"], summary.as_bytes(), 0);
        compare(&nested, &["diff", "--staged", "--numstat", "--numstat", "-z", "-z",
            "--no-renames", "--no-renames", "--", "."], counts.as_bytes(), 0);
        compare(&linked, &["diff", "--cached", "--raw", "--raw", "--no-abbrev",
            "--no-renames", "-z", "--", "mode.txt"], raw.as_bytes(), 0);
        compare(&primary, &["diff", "--cached", "--summary", "--no-renames"],
            b" create mode 100644 primary added.txt\n", 0);
        compare(&primary, &["diff", "--cached", "--numstat", "-z", "--no-renames"],
            b"1\t0\tprimary added.txt\x001\t0\tprimary.txt\0", 0);

        let mut refusals = 0;
        let mut refuse = |args: &[&str], diagnostic: Option<&str>| {
            let prior = snapshot();
            let result = run(native, &linked, root, args);
            assert!(!result.status.success() && result.stdout.is_empty(), "{format} {args:?}: {result:?}");
            if let Some(diagnostic) = diagnostic {
                assert!(String::from_utf8_lossy(&result.stderr).contains(diagnostic), "{result:?}");
            }
            assert_eq!(snapshot(), prior);
            refusals += 1;
        };
        for args in [
            &["diff", "--cached", "--summary", "--numstat", "-z", "--no-renames"][..],
            &["diff", "--cached", "--numstat", "--summary", "-z", "--no-renames"][..],
            &["diff", "--cached", "--raw", "--no-abbrev", "--numstat", "-z", "--no-renames"][..],
            &["diff", "--cached", "--raw", "--no-abbrev", "--summary", "--no-renames"][..],
            &["diff", "--cached", "--summary", "--stat-count=1", "--no-renames"][..],
        ] {
            refuse(args, None);
        }

        let attributes = linked.join(".gitattributes");
        fs::write(&attributes, b"*.bin -diff\n").unwrap();
        refuse(&["diff", "--cached", "--numstat", "-z", "--no-renames", "--", "pick/"], None);
        compare(&linked, &["diff", "--cached", "--summary", "--no-renames", "--", "pick/"],
            summary.as_bytes(), 0);
        compare(&linked, &["diff", "--cached", "--raw", "--no-abbrev", "-z", "--no-renames", "--", "mode.txt"],
            raw.as_bytes(), 0);
        assert_eq!(fs::read(&attributes).unwrap(), b"*.bin -diff\n");
        fs::remove_file(attributes).unwrap();

        let oversized = nested.join("z oversized.bin");
        fs::write(&oversized, vec![0; (256 << 10) + 1]).unwrap();
        git(&linked, &["add", "--", "pick/z oversized.bin"]);
        refuse(&["diff", "--cached", "--numstat", "-z", "--no-renames", "--", "pick/"],
            Some("exceeds the native status limit"));
        compare(&linked, &["diff", "--cached", "--summary", "--no-renames", "--", "pick/z oversized.bin"],
            b" create mode 100644 pick/z oversized.bin\n", 0);
        compare(&nested, &["diff", "--cached", "--numstat", "-z", "--no-renames", "--", "cafΓö£ΓîÉ change.txt"],
            "1\t1\tpick/cafΓö£ΓîÉ change.txt\0".as_bytes(), 0);
        fs::write(admin.join("index"), &before[6]).unwrap();
        fs::remove_file(oversized).unwrap();
        assert_eq!(snapshot(), before);
        println!("{format} staged report integration: {comparisons} exact comparisons and {refusals} empty-output refusals");
        return;
    }
    let expected = concat!(
        " create mode 100644 pick/--new +.bin\n",
        " mode change 100644 => 100755 \"pick/caf\\303\\251 change.txt\"\n",
        " delete mode 100644 pick/drop.bin\n",
        " create mode 100644 pick/new text.txt\n",
        " delete mode 100644 pick/old text.txt\n",
    );
    compare(&linked, &["diff", "--cached", "--summary", "--no-renames",
        "--", "pick/", "pick/old text.txt", "pick/"], expected.as_bytes(), 0);
    compare(&nested, &["diff", "--summary", "--staged", "--no-renames", "--", "cafΓö£ΓîÉ change.txt"],
        b" mode change 100644 => 100755 \"pick/caf\\303\\251 change.txt\"\n", 0);
    compare(&linked, &["diff", "--cached", "--summary", "--no-renames", "--", "mode.txt"],
        b" mode change 100755 => 100644 mode.txt\n", 0);
    compare(&primary, &["diff", "--cached", "--summary", "--no-renames", "--", "primary.txt"], b"", 0);
    compare(&primary, &["diff", "--cached", "--summary", "--no-renames", "--", "pick/"], b"", 0);
    compare(&linked, &["diff", "--cached", "--summary", "--no-renames", "--", "pick sibling"], b"", 0);
    compare(&primary, &["diff", "--cached", "--summary", "--no-renames"],
        b" create mode 100644 primary added.txt\n", 0);

    let mut refusals = 0;
    let mut refuse = |args: &[&str]| {
        let prior = snapshot();
        let result = run(native, &linked, root, args);
        assert!(!result.status.success() && result.stdout.is_empty(), "{format} {args:?}: {result:?}");
        assert_eq!(snapshot(), prior, "{format}: rejected invocation changed metadata");
        refusals += 1;
    };
    for args in [
        &["diff", "--cached", "--summary"][..],
        &["diff", "--summary", "--no-renames"][..],
        &["diff", "--cached", "--summary", "--no-renames", "-z"][..],
        &["diff", "--cached", "--summary", "--no-renames", "--stat"][..],
        &["diff", "--cached", "--summary", "--no-renames", "--find-renames=100%"][..],
        &["diff", "--cached", "--summary", "--no-renames", "-C"][..],
        &["diff", "--cached", "--summary", "--no-renames", "--exit-code"][..],
        &["diff", "--cached", "--summary", "--no-renames", "--", "pick/*.txt"][..],
    ] {
        refuse(args);
    }
    let with_guarded_entry = ["diff", "--cached", "--summary", "--no-renames", "--",
        "pick/--new +.bin", "pick/z guarded.txt"];
    let oid = String::from_utf8(git(&linked, &["rev-parse", "HEAD:pick/old text.txt"])).unwrap();
    let wrong_type = format!("120000,{},pick/z guarded.txt", oid.trim());
    git(&linked, &["update-index", "--add", "--cacheinfo", &wrong_type]);
    refuse(&with_guarded_entry);
    fs::write(admin.join("index"), &before[6]).unwrap();
    assert_eq!(snapshot(), before);
    println!("{format} staged summary: {comparisons} exact comparisons and {refusals} empty-output refusals");
}


fn staged_stat_rename_fixture(stock: &Path, native: &Path, root: &Path, format: &str) {
    let repo = root.join("rename report");
    for dir in ["pick", "before", "after", "old dir", "new dir"] {
        fs::create_dir_all(repo.join(dir)).unwrap();
    }
    let git = |args: &[&str]| checked(run(stock, &repo, root, args));
    git(&["init", "-q", "-b", "main", &format!("--object-format={format}")]);
    git(&["config", "--local", "--no-includes", "core.autocrlf", "false"]);
    for (path, content) in [
        ("pick/old name.txt", &b"first\n"[..]),
        ("before/source.txt", &b"second\n"[..]),
        ("old.bin", &b"\0binary"[..]),
        ("old dir/same.txt", &b"third\n"[..]),
        ("changed.txt", &b"old\n"[..]),
    ] {
        fs::write(repo.join(path), content).unwrap();
    }
    let mut label_pairs = vec![
        ("pick/old \u{e9}.txt", "pick/new \u{4e2d}.txt"),
        ("split/keep/left/old.txt", "split/keep/right/new.txt"),
        ("chain/left/stable/same.txt", "chain/right/stable/same.txt"),
        ("old dir/same.txt", "new dir/same.txt"),
        ("edge/file.txt", "edge/file-dir/file.txt"),
        ("left/plain.txt", "right/e\u{301}.txt"),
    ];
    if !cfg!(windows) {
        label_pairs.push(("pick/\"old quote\".txt", "pick/new quote.txt"));
    }
    for (at, (from, _)) in label_pairs.iter().enumerate() {
        let source = repo.join(from);
        fs::create_dir_all(source.parent().unwrap()).unwrap();
        fs::write(source, format!("label pair {at}\n")).unwrap();
    }
    git(&["add", "."]);
    checked(command(stock, &repo, root, &["commit", "-qm", "Exact rename fixture"])
        .env("GIT_AUTHOR_NAME", "Disposable Fixture")
        .env("GIT_AUTHOR_EMAIL", "fixture@example.invalid")
        .env("GIT_COMMITTER_NAME", "Disposable Fixture")
        .env("GIT_COMMITTER_EMAIL", "fixture@example.invalid")
        .output().unwrap());
    for (from, to) in [
        ("pick/old name.txt", "pick/new name.txt"),
        ("before/source.txt", "after/destination.txt"),
        ("old.bin", "new.bin"),
    ] {
        fs::rename(repo.join(from), repo.join(to)).unwrap();
    }
    fs::write(repo.join("changed.txt"), b"new\n").unwrap();
    git(&["add", "-A"]);
    git(&["update-index", "--chmod=+x", "--", "pick/new name.txt"]);

    let index = repo.join(".git/index");
    let oracle = root.join("temp/rename-oracle.index");
    let snapshot = || [".git/index", ".git/HEAD", ".git/config", ".git/refs/heads/main"]
        .map(|path| fs::read(repo.join(path)).unwrap());
    let mut comparisons = 0;
    let mut compare = |cwd: &Path, args: &[&str]| {
        let before = snapshot();
        fs::copy(&index, &oracle).unwrap();
        let expected = command(stock, cwd, root, args).env("GIT_INDEX_FILE", &oracle).output().unwrap();
        let actual = run(native, cwd, root, args);
        assert!(expected.status.success(), "{format} stock {args:?}: {expected:?}");
        assert_eq!(actual.status, expected.status, "{format} {args:?}: {actual:?}");
        assert_eq!(String::from_utf8_lossy(&actual.stdout), String::from_utf8_lossy(&expected.stdout), "{format} {args:?}");
        assert_eq!(actual.stdout, expected.stdout);
        assert!(actual.stderr.is_empty() && expected.stderr.is_empty(), "{format} {args:?}");
        assert_eq!(snapshot(), before);
        comparisons += 1;
    };
    for suffix in [
        &[][..],
        &["--stat-width=120", "--stat-name-width=46", "--stat-count=2"][..],
        &["--", "pick"][..],
        &["--", "pick/old name.txt"][..],
        &["--", "pick/new name.txt"][..],
        &["--", "before/source.txt", "after/destination.txt"][..],
        &["--", "old.bin", "new.bin"][..],
    ] {
        let mut args = vec!["diff", "--cached", "--summary", "--stat", "--find-renames=100%"];
        args.extend(suffix);
        compare(&repo, &args);
    }
    compare(&repo.join("pick"), &["diff", "--cached", "--summary", "--find-renames=100%", "--", "."]);
    compare(&repo, &["diff", "--cached", "--summary", "--stat", "--no-renames"]);
    compare(&repo, &["diff", "--cached", "--summary", "--find-renames=100%"]);

    let mut rename_paths = vec!["add", "-A", "--"];
    for (from, to) in &label_pairs {
        let destination = repo.join(to);
        fs::create_dir_all(destination.parent().unwrap()).unwrap();
        fs::rename(repo.join(from), destination).unwrap();
        rename_paths.extend([*from, *to]);
    }
    git(&rename_paths);
    let pair_report = ["diff", "--cached", "--summary", "--find-renames=100%"];
    for (from, to) in &label_pairs {
        let mut args = pair_report.to_vec();
        args.extend(["--stat", "--stat-width=120", "--", from, to]);
        compare(&repo, &args);
        args.remove(4);
        args.remove(4);
        compare(&repo, &args);
    }
    compare(&repo, &["diff", "--cached", "--summary", "--stat", "--find-renames=100%",
        "--stat-width=160", "--stat-count=4"]);

    let numeric = ["diff", "--cached", "--numstat", "--find-renames=100%"];
    for paths in [
        &[][..],
        &["old.bin", "new.bin"][..],
        &["pick/old name.txt", "pick/new name.txt"][..],
        &["pick/old name.txt"][..],
        &["changed.txt"][..],
        &[label_pairs[0].0, label_pairs[0].1][..],
        &[label_pairs[2].0, label_pairs[2].1][..],
    ] {
        let mut args = numeric.to_vec();
        args.push("--");
        args.extend(paths);
        compare(&repo, &args);
        args.insert(4, "-z");
        compare(&repo, &args);
    }
    for (from, to) in &label_pairs[5..] {
        let mut args = numeric.to_vec();
        args.extend(["--", from, to]);
        compare(&repo, &args);
        args.insert(4, "-z");
        compare(&repo, &args);
    }
    compare(&repo, &["diff", "--cached", "--numstat", "-z", "--no-renames"]);
    let config = repo.join(".git/config");
    let saved_config = fs::read(&config).unwrap();
    git(&["config", "--local", "--no-includes", "core.quotePath", "false"]);
    let mut raw_names = numeric.to_vec();
    raw_names.extend(["-z", "--", label_pairs[0].0, label_pairs[0].1]);
    compare(&repo, &raw_names);
    fs::write(&config, &saved_config).unwrap();

    let mut refusals = 0;
    let mut refuse = |args: &[&str]| {
        let before = snapshot();
        let result = run(native, &repo, root, args);
        assert!(!result.status.success() && result.stdout.is_empty(), "{format} {args:?}: {result:?}");
        assert_eq!(snapshot(), before);
        refusals += 1;
    };
    for flags in [
        &["--find-renames=100%", "--no-renames"][..], &["--find-renames=80%"], &["--find-copies"],
        &["--find-renames=100%", "--stat-name-width=8"], &["--find-renames=100%", "--", "../outside"],
    ] {
        let mut args = vec!["diff", "--cached", "--summary", "--stat"];
        args.extend(flags);
        refuse(&args);
    }
    let exact = ["diff", "--cached", "--summary", "--stat", "--find-renames=100%"];
    refuse(&["diff", "--cached", "--numstat", "--find-renames=100%", "--no-renames"]);
    refuse(&["diff", "--cached", "--numstat", "--find-renames=100%", "--no-renames", "-z"]);
    refuse(&["diff", "--cached", "--numstat", "--find-renames=80%"]);
    refuse(&["diff", "--cached", "--numstat", "--find-copies"]);
    refuse(&["diff", "--cached", "--numstat", "--find-renames=100%", "--", "../outside"]);
    let original_index = fs::read(&index).unwrap();
    fs::copy(repo.join("pick/new name.txt"), repo.join("competing.txt")).unwrap();
    git(&["add", "--", "competing.txt"]);
    refuse(&exact);
    refuse(&numeric);
    fs::write(&index, &original_index).unwrap();

    let config = repo.join(".git/config");
    let initial_config = fs::read(&config).unwrap();
    git(&["config", "--local", "--no-includes", "core.quotePath", "false"]);
    let mut unquoted = pair_report.to_vec();
    unquoted.extend(["--", label_pairs[0].0, label_pairs[0].1]);
    refuse(&unquoted);
    unquoted.insert(4, "--stat");
    refuse(&unquoted);
    let mut unquoted_numstat = numeric.to_vec();
    unquoted_numstat.extend(["--", label_pairs[0].0, label_pairs[0].1]);
    refuse(&unquoted_numstat);
    fs::write(config, initial_config).unwrap();

    let mut truncated = exact.to_vec();
    truncated.extend(["--stat-name-width=8", "--", label_pairs[0].0, label_pairs[0].1]);
    refuse(&truncated);

    if cfg!(windows) {
        let mut invalid_component = exact.to_vec();
        invalid_component.extend(["--", "pick/\"old quote\".txt"]);
        refuse(&invalid_component);
    }
    #[cfg(target_os = "linux")]
    {
        use std::os::unix::ffi::OsStrExt as _;
        let invalid = std::ffi::OsStr::from_bytes(b"invalid-\xff.txt");
        fs::write(repo.join(invalid), b"invalid UTF-8 label\n").unwrap();
        checked(command(stock, &repo, root, &["add", "--"]).arg(invalid).output().unwrap());
        refuse(&exact);
        fs::write(&index, &original_index).unwrap();
    }

    fs::write(repo.join("before/.gitattributes"), b"*.txt -diff\n").unwrap();
    refuse(&exact);
    refuse(&numeric);
    println!("{format} exact staged rename reports: {comparisons} stock comparisons and {refusals} empty-output refusals");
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
    fs::write(nested.join("cafΓö£ΓîÉ.bin"), b"\x00data").unwrap();
    git(&["add", "--", "readme.txt", "review/cafΓö£ΓîÉ.bin"]);
    git(&["update-index", "--chmod=+x", "--", "readme.txt"]);
    let oid = |name| String::from_utf8(git(&["rev-parse", name])).unwrap().trim().to_owned();
    let first = oid(":readme.txt");
    let second = oid(":review/cafΓö£ΓîÉ.bin");
    let zero = "0".repeat(if format == "sha1" { 40 } else { 64 });
    let text = format!(
        ":000000 100755 {zero} {first} A\treadme.txt\n\
         :000000 100644 {zero} {second} A\t\"review/caf\\303\\251.bin\"\n");
    let nul = format!(
        ":000000 100755 {zero} {first} A\0readme.txt\0\
         :000000 100644 {zero} {second} A\0review/cafΓö£ΓîÉ.bin\0");
    compare(&root, &[], text.as_bytes());
    compare(&root, &["-z"], nul.as_bytes());
    compare(&nested, &["-z", "--", "cafΓö£ΓîÉ.bin"],
        format!(":000000 100644 {zero} {second} A\0review/cafΓö£ΓîÉ.bin\0").as_bytes());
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
    expected.push_str(&format!(":000000 100644 {zero} {second} A\0review/cafΓö£ΓîÉ.bin\0"));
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
        ("review/cafΓö£ΓîÉ old.txt", "rename content\n"), ("review/delete.txt", "old content\n"),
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
    let renamed = oid(&primary, "HEAD:review/cafΓö£ΓîÉ old.txt");
    let mut comparisons = 0;
    let mut refusals = 0;

    for (cwd, index, content) in [
        (&primary, primary.join(".git/index"), "primary staged\n"),
        (&linked, admin.join("index"), "linked staged\n"),
    ] {
        let dir = cwd.join("review");
        fs::rename(dir.join("cafΓö£ΓîÉ old.txt"), dir.join("dΓö£ΓîÉplacΓö£ΓîÉ new.txt")).unwrap();
        fs::remove_file(dir.join("delete.txt")).unwrap();
        fs::write(dir.join("add.txt"), content).unwrap();
        fs::write(dir.join("modify.txt"), content).unwrap();
        git(cwd, &["add", "-A"]);
        git(cwd, &["update-index", "--chmod=+x", "--", "review/mode.txt", "review/dΓö£ΓîÉplacΓö£ΓîÉ new.txt"]);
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
                 :100644 100755 {renamed} {renamed} R100\0review/cafΓö£ΓîÉ old.txt\0review/dΓö£ΓîÉplacΓö£ΓîÉ new.txt\0\
                 :100644 100755 {mode} {mode} M\0review/mode.txt\0\
                 :100644 100644 {before_edit} {edited} M\0review/modify.txt\0");
            compare(&dir, &["diff", "--raw", "--staged", "--no-abbrev", "--find-renames=100%", "-z", "--", "."], nul.as_bytes());
            let deletion = format!(":100644 000000 {renamed} {zero} D\0review/cafΓö£ΓîÉ old.txt\0");
            let creation = format!(":000000 100755 {zero} {renamed} A\0review/dΓö£ΓîÉplacΓö£ΓîÉ new.txt\0");
            compare(&dir, &["diff", "--cached", "--raw", "--no-abbrev", "--find-renames=100%", "-z", "--", "cafΓö£ΓîÉ old.txt"], deletion.as_bytes());
            compare(&dir, &["diff", "--cached", "--raw", "--no-abbrev", "--find-renames=100%", "-z", "--", "dΓö£ΓîÉplacΓö£ΓîÉ new.txt"], creation.as_bytes());
            compare(cwd, &["diff", "--cached", "--raw", "--no-abbrev", "--no-renames", "-z", "--", "review/cafΓö£ΓîÉ old.txt", "review/dΓö£ΓîÉplacΓö£ΓîÉ new.txt"],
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
                 :100644 000000 {renamed} {zero} D\0review/cafΓö£ΓîÉ old.txt\0\
                 :100644 000000 {deleted} {zero} D\0review/delete.txt\0\
                 :000000 100755 {zero} {renamed} A\0review/dΓö£ΓîÉplacΓö£ΓîÉ new.txt\0\
                 :100644 100755 {mode} {mode} M\0review/mode.txt\0\
                 :100644 100644 {before_edit} {edited} M\0review/modify.txt\0");
            compare(&dir, &["diff", "--raw", "--staged", "--no-abbrev", "--no-renames", "-z", "--", "."], nul.as_bytes());
            let deletion = format!(":100644 000000 {renamed} {zero} D\0review/cafΓö£ΓîÉ old.txt\0");
            let creation = format!(":000000 100755 {zero} {renamed} A\0review/dΓö£ΓîÉplacΓö£ΓîÉ new.txt\0");
            compare(&dir, &["diff", "--cached", "--raw", "--no-abbrev", "--no-renames", "-z", "--", "cafΓö£ΓîÉ old.txt"], deletion.as_bytes());
            compare(&dir, &["diff", "--cached", "--raw", "--no-abbrev", "--no-renames", "-z", "--", "dΓö£ΓîÉplacΓö£ΓîÉ new.txt"], creation.as_bytes());
            compare(cwd, &["diff", "--cached", "--raw", "--no-abbrev", "--no-renames", "-z", "--", "review/cafΓö£ΓîÉ old.txt", "review/dΓö£ΓîÉplacΓö£ΓîÉ new.txt"],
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
            fs::copy(dir.join("dΓö£ΓîÉplacΓö£ΓîÉ new.txt"), &second_destination).unwrap();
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
fn status_linked_exact_rename_fixture(stock: &Path, native: &Path, root: &Path, format: &str) {
    let scope = root.join(format);
    let primary = scope.join("a");
    let linked = scope.join("b");
    let nested = linked.join("sub");
    let xdg = scope.join("xdg");
    fs::create_dir_all(primary.join("sub")).unwrap();
    fs::create_dir_all(xdg.join("git")).unwrap();
    let invoke = |exe: &Path, cwd: &Path, args: &[&str]| {
        command(exe, cwd, &scope, args)
            .env("GIT_CONFIG_GLOBAL", if cfg!(windows) { "NUL" } else { "/dev/null" })
            .env("XDG_CONFIG_HOME", &xdg)
            .env("GIT_AUTHOR_NAME", "Disposable Fixture")
            .env("GIT_AUTHOR_EMAIL", "fixture@example.invalid")
            .env("GIT_COMMITTER_NAME", "Disposable Fixture")
            .env("GIT_COMMITTER_EMAIL", "fixture@example.invalid")
            .env("GIT_AUTHOR_DATE", "2026-12-07T12:00:00Z")
            .env("GIT_COMMITTER_DATE", "2026-12-07T12:00:00Z")
            .stdin(std::process::Stdio::null())
            .output().unwrap()
    };
    let git = |cwd: &Path, args: &[&str]| checked(invoke(stock, cwd, args));
    let id = |args: &[&str]| String::from_utf8(git(&primary, args)).unwrap().trim_end().to_owned();
    git(&primary, &["init", "-q", "-b", "main", &format!("--object-format={format}")]);
    git(&primary, &["config", "--local", "core.autocrlf", "false"]);
    fs::write(primary.join("old name.txt"), b"rename contents\n").unwrap();
    fs::write(primary.join("sub/a-edit.txt"), b"base\n").unwrap();
    git(&primary, &["add", "--", "old name.txt", "sub/a-edit.txt"]);
    let tree = id(&["write-tree"]);
    let tip = id(&["-c", "commit.gpgSign=false", "commit-tree", &tree, "-m", "Linked rename status"]);
    git(&primary, &["update-ref", "refs/heads/main", &tip]);
    git(&primary, &["worktree", "add", "-q", "--detach", linked.to_str().unwrap()]);
    git(&linked, &["mv", "--", "old name.txt", "sub/new name.txt"]);
    fs::write(nested.join("a-edit.txt"), b"unstaged change\n").unwrap();

    let pointer = fs::read_to_string(linked.join(".git")).unwrap();
    let admin = Path::new(pointer.trim_end().strip_prefix("gitdir: ").unwrap());
    let observed = [
        primary.join(".git/index"), primary.join(".git/refs/heads/main"),
        linked.join(".git"), admin.join("HEAD"), admin.join("index"),
        nested.join("a-edit.txt"), nested.join("new name.txt"),
    ];
    let snapshot = || observed.iter().map(|path| fs::read(path).unwrap()).collect::<Vec<_>>();
    let before = snapshot();
    let modified = id(&["rev-parse", "HEAD:sub/a-edit.txt"]);
    let renamed = id(&["rev-parse", "HEAD:old name.txt"]);
    let rows = format!(
        "1 .M N... 100644 100644 100644 {modified} {modified} sub/a-edit.txt\0\
         2 R. N... 100644 100644 100644 {renamed} {renamed} R100 sub/new name.txt\0old name.txt\0"
    );
    let with_branch = format!("# branch.oid {tip}\0# branch.head (detached)\0{rows}");
    let branch_text = format!(
        "# branch.oid {tip}\n# branch.head (detached)\n\
         1 .M N... 100644 100644 100644 {modified} {modified} a-edit.txt\n\
         2 R. N... 100644 100644 100644 {renamed} {renamed} R100 new name.txt\t../old name.txt\n"
    );
    for (branch, nul, expected) in [
        (false, true, rows),
        (true, true, with_branch),
        (true, false, branch_text),
    ] {
        let mut args = vec!["status", "--porcelain=v2", "--find-renames=100%", "-uno"];
        if branch {
            args.extend(["--branch", "--no-ahead-behind"]);
        }
        if nul {
            args.push("-z");
        }
        for exe in [stock, native] {
            let result = invoke(exe, &nested, &args);
            assert!(result.status.success() && result.stderr.is_empty(), "{format}: {result:?}");
            assert_eq!(result.stdout, expected.as_bytes(), "{format}: {exe:?} {args:?}");
            assert_eq!(snapshot(), before, "{format}: status changed fixture state");
            assert!(!linked.join("old name.txt").exists(), "{format}: old path reappeared");
        }
    }
}

fn status_exact_rename_fixture(stock: &Path, native: &Path, root: &Path, format: &str) {
    let repo = root.join(format);
    fs::create_dir(&repo).unwrap();
    fs::create_dir_all(repo.join("xdg/git")).unwrap();
    let invoke = |exe: &Path, args: &[&str]| {
        command(exe, &repo, root, args)
            .env("GIT_CONFIG_GLOBAL", if cfg!(windows) { "NUL" } else { "/dev/null" })
            .env("XDG_CONFIG_HOME", repo.join("xdg"))
            .output().unwrap()
    };
    let git = |args: &[&str]| checked(invoke(stock, args));
    git(&["init", "-q", "-b", "main", &format!("--object-format={format}")]);
    fs::write(repo.join("from.txt"), b"rename contents\n").unwrap();
    fs::write(repo.join("z-removed.txt"), b"independent deletion\n").unwrap();
    git(&["add", "--", "from.txt", "z-removed.txt"]);
    checked(command(stock, &repo, root, &["commit", "-qm", "Status rename fixture"])
        .env("GIT_AUTHOR_NAME", "Disposable Fixture")
        .env("GIT_AUTHOR_EMAIL", "fixture@example.invalid")
        .env("GIT_COMMITTER_NAME", "Disposable Fixture")
        .env("GIT_COMMITTER_EMAIL", "fixture@example.invalid")
        .output().unwrap());

    checked(command(stock, &repo, root, &["commit", "-qm", "Advance fixture tip", "--allow-empty"])
        .env("GIT_AUTHOR_NAME", "Disposable Fixture")
        .env("GIT_AUTHOR_EMAIL", "fixture@example.invalid")
        .env("GIT_COMMITTER_NAME", "Disposable Fixture")
        .env("GIT_COMMITTER_EMAIL", "fixture@example.invalid")
        .output().unwrap());
    git(&["config", "--local", "remote.fixture.fetch", "+refs/heads/*:refs/remotes/fixture/*"]);
    git(&["config", "--local", "branch.main.remote", "fixture"]);
    git(&["config", "--local", "branch.main.merge", "refs/heads/main"]);
    git(&["update-ref", "refs/remotes/fixture/main", "HEAD"]);
    let tip = String::from_utf8(git(&["rev-parse", "HEAD"])).unwrap();
    let id = String::from_utf8(git(&["rev-parse", "HEAD:from.txt"])).unwrap();
    let id = id.trim_end();
    let usual = ["status", "--porcelain=v2", "-z", "-uno"];
    let exact = ["status", "--porcelain=v2", "-z", "-uno", "--find-renames=100%"];
    let snapshot = || ["index", "HEAD", "refs/heads/main", "refs/remotes/fixture/main", "config"]
        .map(|name| fs::read(repo.join(".git").join(name)).unwrap());
    let compare = |args: &[&str], expected: &[u8]| {
        let before = snapshot();
        for exe in [stock, native] {
            let actual = invoke(exe, args);
            assert!(actual.status.success() && actual.stderr.is_empty(), "{format}: {actual:?}");
            assert_eq!(actual.stdout, expected, "{format}: {args:?}");
            assert_eq!(snapshot(), before);
        }
    };
    fs::write(repo.join("from.txt"), b"unstaged contents\n").unwrap();
    compare(&usual, format!("1 .M N... 100644 100644 100644 {id} {id} from.txt\0").as_bytes());
    fs::write(repo.join("from.txt"), b"rename contents\n").unwrap();

    let refuse = |args: &[&str]| {
        let before = snapshot();
        let refused = invoke(native, args);
        assert!(!refused.status.success() && refused.stdout.is_empty(), "{format}: {args:?}: {refused:?}");
        assert_eq!(snapshot(), before);
    };

    git(&["mv", "from.txt", "to space.txt"]);
    let renamed = format!("2 R. N... 100644 100644 100644 {id} {id} R100 to space.txt\0from.txt\0");
    compare(&exact, renamed.as_bytes());
    let combined = ["status", "--porcelain=v2", "--branch", "--no-ahead-behind", "-uno", "--find-renames=100%"];
    let combined_nul = ["status", "--porcelain=v2", "--branch", "--no-ahead-behind", "-uno", "--find-renames=100%", "-z"];
    let compare_combined = |args: &[&str], ab: &str, rows: &str| {
        let headers = format!("# branch.oid {}\0# branch.head main\0# branch.upstream fixture/main\0# branch.ab {ab}\0", tip.trim_end());
        let mut expected = format!("{headers}{rows}");
        if !args.contains(&"-z") {
            expected = expected.replace("to space.txt\0from.txt\0", "to space.txt\tfrom.txt\0")
                .replace('\0', "\n");
        }
        compare(args, expected.as_bytes());
    };
    compare_combined(&combined, "+0 -0", &renamed);
    compare_combined(&combined_nul, "+0 -0", &renamed);
    git(&["update-ref", "refs/remotes/fixture/main", "HEAD^"]);
    compare_combined(&combined, "+? -?", &renamed);
    compare_combined(&combined_nul, "+? -?", &renamed);
    let mut text_both = combined.to_vec();
    text_both.insert(5, "--no-renames");
    let mut nul_both = combined_nul.to_vec();
    nul_both.push("--no-renames");
    compare_combined(&text_both, "+? -?", &renamed);
    compare_combined(&nul_both, "+? -?", &renamed);
    let no_renames = ["status", "--porcelain=v2", "-z", "-uno", "--no-renames"];
    let zero = "0".repeat(id.len());
    let deleted = format!("1 D. N... 100644 000000 000000 {id} {zero} from.txt\0");
    let added = |status| format!("1 A{status} N... 000000 100644 100644 {zero} {id} to space.txt\0");
    let separate = format!("{deleted}{}", added('.'));
    compare(&no_renames, separate.as_bytes());
    for flags in [["--no-renames", "--find-renames=100%"], ["--find-renames=100%", "--no-renames"]] {
        let [first, second] = flags;
        compare(&["status", "--porcelain=v2", "-z", "-uno", first, second], renamed.as_bytes());
    }
    refuse(&usual);

    fs::write(repo.join("to space.txt"), b"edited after staging\n").unwrap();
    let edited_rename = renamed.replacen("2 R.", "2 RM", 1);
    compare(&exact, edited_rename.as_bytes());
    compare_combined(&combined, "+? -?", &edited_rename);
    compare_combined(&combined_nul, "+? -?", &edited_rename);
    let edited = format!("{deleted}{}", added('M'));
    compare(&no_renames, edited.as_bytes());

    fs::write(repo.join("other.txt"), b"rename contents\n").unwrap();
    git(&["add", "--", "other.txt"]);
    refuse(&exact);
    refuse(&combined);
    refuse(&combined_nul);
    let other = format!("1 A. N... 000000 100644 100644 {zero} {id} other.txt\0");
    compare(&no_renames, format!("{deleted}{other}{}", added('M')).as_bytes());

    fs::write(repo.join("other.txt"), b"independent addition\n").unwrap();
    git(&["add", "--", "other.txt"]);
    let other_id = String::from_utf8(git(&["rev-parse", ":other.txt"])).unwrap();
    let other = format!("1 A. N... 000000 100644 100644 {zero} {} other.txt\0", other_id.trim_end());
    compare(&no_renames, format!("{deleted}{other}{}", added('M')).as_bytes());

    for args in [
        &["status", "--porcelain=v1", "-z", "--no-renames"][..],
        &["status", "--porcelain=v2", "--no-renames"][..],
        &["status", "--porcelain=v2", "-z", "--no-renames", "--find-renames=50%"][..],
    ] {
        refuse(args);
    }
    git(&["config", "--local", "status.showUntrackedFiles", "no"]);
    compare(&["status", "--porcelain=v2", "-z", "--no-renames"], format!("{deleted}{other}{}", added('M')).as_bytes());
    git(&["config", "--local", "status.renames", "false"]);
    refuse(&no_renames);
    refuse(&exact);
    git(&["config", "--local", "--unset", "status.renames"]);

    let removed_id = String::from_utf8(git(&["rev-parse", "HEAD:z-removed.txt"])).unwrap();
    let removed = format!(
        "1 D. N... 100644 000000 000000 {} {zero} z-removed.txt\0",
        removed_id.trim_end(),
    );
    fs::write(repo.join("to space.txt"), b"rename contents\n").unwrap();
    git(&["rm", "-q", "--", "z-removed.txt"]);
    let mixed = format!("{other}{renamed}{removed}");
    compare(&exact, mixed.as_bytes());
    compare_combined(&combined, "+? -?", &mixed);
    compare_combined(&combined_nul, "+? -?", &mixed);
    compare(&no_renames, format!("{deleted}{other}{}{removed}", added('.')).as_bytes());
    refuse(&usual);

    git(&["mv", "to space.txt", "from.txt"]);
    let unmatched = format!("{other}{removed}");
    compare(&exact, unmatched.as_bytes());
    compare(&no_renames, unmatched.as_bytes());
    refuse(&usual);

    refuse(&["status", "--porcelain=v2", "--find-renames=100%"]);
    refuse(&["status", "--porcelain=v2", "--no-ahead-behind", "--find-renames=100%"]);
    println!("{format}: 24 status byte comparisons and 13 empty-output refusals passed with unchanged metadata");
}

fn status_primary_rename_and_spaced_edit_fixture(stock: &Path, native: &Path, root: &Path, format: &str) {
    let repo = root.join(format);
    fs::create_dir(&repo).unwrap();
    let git = |args: &[&str]| {
        let result = command(stock, &repo, root, args)
            .env("GIT_AUTHOR_NAME", "Fixture")
            .env("GIT_AUTHOR_EMAIL", "fixture@example.invalid")
            .env("GIT_COMMITTER_NAME", "Fixture")
            .env("GIT_COMMITTER_EMAIL", "fixture@example.invalid")
            .env("GIT_AUTHOR_DATE", "2026-12-07T12:00:00Z")
            .env("GIT_COMMITTER_DATE", "2026-12-07T12:00:00Z")
            .stdin(std::process::Stdio::null())
            .output().unwrap();
        String::from_utf8(checked(result)).unwrap().trim_end().to_owned()
    };
    git(&["init", "-q", "-b", "main", "--template=", &format!("--object-format={format}")]);
    git(&["config", "--local", "core.autocrlf", "false"]);
    fs::write(repo.join("old name.txt"), b"rename contents\n").unwrap();
    fs::write(repo.join("z edit.txt"), b"base\n").unwrap();
    git(&["add", "--", "old name.txt", "z edit.txt"]);
    let tree = git(&["write-tree"]);
    let tip = git(&["-c", "commit.gpgSign=false", "commit-tree", &tree, "-m", "Status spacing fixture"]);
    git(&["update-ref", "refs/heads/main", &tip]);

    let renamed = git(&["rev-parse", "HEAD:old name.txt"]);
    let edited = git(&["rev-parse", "HEAD:z edit.txt"]);
    git(&["mv", "--", "old name.txt", "a renamed.txt"]);
    fs::write(repo.join("z edit.txt"), b"unstaged change\n").unwrap();

    fs::create_dir_all(repo.join("xdg/git")).unwrap();
    let before = ref_inventory_snapshot(&repo);
    let expected = format!(
        "2 R. N... 100644 100644 100644 {renamed} {renamed} R100 a renamed.txt\0old name.txt\0\
         1 .M N... 100644 100644 100644 {edited} {edited} z edit.txt\0"
    );
    let args = ["status", "--porcelain=v2", "-z", "-uno", "--find-renames=100%"];
    // SHA-1 stock output for these unchanged rows is covered by the retained
    // reference. Run stock status only for the outstanding SHA-256 case.
    let stock_comparison = (format == "sha256").then_some(stock);
    for exe in stock_comparison.into_iter().chain([native]) {
        let result = command(exe, &repo, root, &args)
            .env("GIT_CONFIG_GLOBAL", if cfg!(windows) { "NUL" } else { "/dev/null" })
            .env("XDG_CONFIG_HOME", repo.join("xdg"))
            .output().unwrap();
        assert_eq!(result.status.code(), Some(0), "{format}: {exe:?}: {result:?}");
        assert!(result.stderr.is_empty(), "{format}: {exe:?}: {result:?}");
        assert_eq!(result.stdout, expected.as_bytes(), "{format}: {exe:?}");
        assert_eq!(ref_inventory_snapshot(&repo), before, "{format}: {exe:?}");
    }
    println!("{format}: primary rename and spaced tracked edit NUL check; snapshot unchanged");
}

fn status_primary_split_deletions_fixture(stock: &Path, native: &Path, root: &Path, format: &str) {
    let repo = root.join(format);
    let config = repo.join("xdg");
    fs::create_dir_all(config.join("git")).unwrap();
    let isolated = |exe: &Path, args: &[&str]| {
        let mut invocation = command(exe, &repo, root, args);
        invocation
            .env("GIT_CONFIG_GLOBAL", if cfg!(windows) { "NUL" } else { "/dev/null" })
            .env("XDG_CONFIG_HOME", &config)
            .stdin(std::process::Stdio::null());
        invocation
    };
    let git = |args: &[&str]| {
        let result = isolated(stock, args)
            .env("GIT_AUTHOR_NAME", "Fixture")
            .env("GIT_AUTHOR_EMAIL", "fixture@example.invalid")
            .env("GIT_COMMITTER_NAME", "Fixture")
            .env("GIT_COMMITTER_EMAIL", "fixture@example.invalid")
            .env("GIT_AUTHOR_DATE", "2026-12-07T12:00:00Z")
            .env("GIT_COMMITTER_DATE", "2026-12-07T12:00:00Z")
            .output().unwrap();
        String::from_utf8(checked(result)).unwrap().trim_end().to_owned()
    };
    git(&["init", "-q", "-b", "main", "--template=", &format!("--object-format={format}")]);
    git(&["config", "--local", "core.autocrlf", "false"]);
    fs::write(repo.join("a-worktree.txt"), b"worktree deletion\n").unwrap();
    fs::write(repo.join("z-staged.txt"), b"staged deletion\n").unwrap();
    git(&["add", "--", "a-worktree.txt", "z-staged.txt"]);
    let tree = git(&["write-tree"]);
    let tip = git(&["-c", "commit.gpgSign=false", "commit-tree", &tree, "-m", "Status deletions fixture"]);
    git(&["update-ref", "refs/heads/main", &tip]);

    let worktree_id = git(&["rev-parse", "HEAD:a-worktree.txt"]);
    let staged_id = git(&["rev-parse", "HEAD:z-staged.txt"]);
    fs::remove_file(repo.join("a-worktree.txt")).unwrap();
    git(&["rm", "-q", "--", "z-staged.txt"]);

    let before = ref_inventory_snapshot(&repo);
    let zero = "0".repeat(staged_id.len());
    let expected = format!(
        "1 .D N... 100644 100644 000000 {worktree_id} {worktree_id} a-worktree.txt\0\
         1 D. N... 100644 000000 000000 {staged_id} {zero} z-staged.txt\0"
    );
    let args = ["status", "--porcelain=v2", "-z", "-uno"];
    for exe in [stock, native] {
        let result = isolated(exe, &args).output().unwrap();
        assert_eq!(result.status.code(), Some(0), "{format}: {exe:?}: {result:?}");
        assert!(result.stderr.is_empty(), "{format}: {exe:?}: {result:?}");
        assert_eq!(result.stdout, expected.as_bytes(), "{format}: {exe:?}");
        assert_eq!(ref_inventory_snapshot(&repo), before, "{format}: {exe:?}");
    }
    println!("{format}: primary worktree and staged deletion NUL comparison; snapshot unchanged");
}

fn status_filemode_fixture(stock: &Path, native: &Path, root: &Path, format: &str) {
    let scope = root.join(format);
    let repo = scope.join("repo");
    let path = repo.join("ordinary.txt");
    fs::create_dir_all(&repo).unwrap();
    fs::create_dir_all(scope.join("xdg/git")).unwrap();
    let invoke = |exe: &Path, args: &[&str]| {
        command(exe, &repo, &scope, args)
            .env("GIT_CONFIG_GLOBAL", if cfg!(windows) { "NUL" } else { "/dev/null" })
            .env("XDG_CONFIG_HOME", scope.join("xdg"))
            .env("GIT_AUTHOR_NAME", "Disposable Fixture")
            .env("GIT_AUTHOR_EMAIL", "fixture@example.invalid")
            .env("GIT_COMMITTER_NAME", "Disposable Fixture")
            .env("GIT_COMMITTER_EMAIL", "fixture@example.invalid")
            .env("GIT_AUTHOR_DATE", "2026-12-07T12:00:00Z")
            .env("GIT_COMMITTER_DATE", "2026-12-07T12:00:00Z")
            .output().unwrap()
    };
    let git = |args: &[&str]| checked(invoke(stock, args));
    let id = |args: &[&str]| String::from_utf8(git(args)).unwrap().trim_end().to_owned();
    git(&["init", "-q", "-b", "main", &format!("--object-format={format}")]);
    git(&["config", "--local", "core.autocrlf", "false"]);
    fs::write(&path, b"mode fixture\n").unwrap();

    #[cfg(target_os = "linux")]
    let set_work_mode = |executable| {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&path, fs::Permissions::from_mode(if executable { 0o755 } else { 0o644 }))
            .unwrap();
    };
    #[cfg(target_os = "linux")]
    set_work_mode(false);
    git(&["add", "--", "ordinary.txt"]);
    git(&["update-index", "--chmod=-x", "--", "ordinary.txt"]);
    let blob = id(&["hash-object", "ordinary.txt"]);
    let tree = id(&["write-tree"]);
    let commit = id(&["-c", "commit.gpgSign=false", "commit-tree", &tree, "-m", "Base"]);
    git(&["update-ref", "refs/heads/main", &commit]);

    let snapshot = || {
        let files = [".git/HEAD", ".git/index", ".git/config", ".git/refs/heads/main", "ordinary.txt"]
            .map(|name| fs::read(repo.join(name)).unwrap());
        #[cfg(target_os = "linux")]
        {
            use std::os::unix::fs::PermissionsExt;
            (files, fs::metadata(&path).unwrap().permissions().mode())
        }
        #[cfg(windows)]
        {
            files
        }
    };
    let mut comparisons = 0;
    let mut refusals = 0;
    for monitors_mode in [false, true] {
        git(&["config", "--local", "core.filemode", if monitors_mode { "true" } else { "false" }]);
        for (staged, working) in [(false, false), (false, true), (true, false), (true, true)] {
            if cfg!(windows) && working {
                continue;
            }
            git(&["update-index", if staged { "--chmod=+x" } else { "--chmod=-x" }, "--", "ordinary.txt"]);
            #[cfg(target_os = "linux")]
            set_work_mode(working);

            let index_mode = if staged { "100755" } else { "100644" };
            let work_mode = if monitors_mode {
                if working { "100755" } else { "100644" }
            } else {
                index_mode
            };
            let modified = work_mode != index_mode;
            let (v1, v2) = if staged || modified {
                let x = if staged { 'M' } else { ' ' };
                let y = if modified { 'M' } else { ' ' };
                let v2_x = if staged { 'M' } else { '.' };
                let v2_y = if modified { 'M' } else { '.' };
                (
                    format!("{x}{y} ordinary.txt\n"),
                    format!("1 {v2_x}{v2_y} N... 100644 {index_mode} {work_mode} {blob} {blob} ordinary.txt\0"),
                )
            } else {
                (String::new(), String::new())
            };
            for (args, expected) in [
                (&["status", "--porcelain=v1", "-uno"][..], v1),
                (&["status", "--porcelain=v2", "-z", "-uno"][..], v2),
            ] {
                let before = snapshot();
                let oracle = invoke(stock, args);
                assert!(oracle.status.success() && oracle.stderr.is_empty(), "{format}: {args:?}: {oracle:?}");
                assert_eq!(oracle.stdout, expected.as_bytes(), "{format}: stock {monitors_mode} {staged} {working} {args:?}");
                let actual = invoke(native, args);
                if cfg!(windows) && monitors_mode {
                    assert!(!actual.status.success() && actual.stdout.is_empty() && !actual.stderr.is_empty(),
                        "{format}: Windows mode monitoring should refuse: {actual:?}");
                    refusals += 1;
                } else {
                    assert!(actual.status.success() && actual.stderr.is_empty(), "{format}: {args:?}: {actual:?}");
                    assert_eq!(actual.stdout, oracle.stdout,
                        "{format}: native {monitors_mode} {staged} {working} {args:?}");
                    comparisons += 1;
                }
                assert_eq!(snapshot(), before);
            }
        }
    }
    assert_eq!((comparisons, refusals), if cfg!(windows) { (4, 4) } else { (16, 0) });
    println!("{format}: {comparisons} filemode stock comparisons and {refusals} empty-output refusals");
}


fn status_literal_path_fixture(stock: &Path, native: &Path, root: &Path, format: &str) {
    let scope = root.join(format);
    let repo = scope.join("repo");
    let nested = repo.join("sub");
    fs::create_dir_all(nested.join("dir")).unwrap();
    fs::create_dir_all(nested.join("dir-other")).unwrap();
    fs::create_dir_all(scope.join("xdg/git")).unwrap();
    let invoke = |exe: &Path, cwd: &Path, args: &[&str]| {
        command(exe, cwd, &scope, args)
            .env("GIT_CONFIG_GLOBAL", if cfg!(windows) { "NUL" } else { "/dev/null" })
            .env("XDG_CONFIG_HOME", scope.join("xdg"))
            .env("GIT_AUTHOR_NAME", "Disposable Fixture")
            .env("GIT_AUTHOR_EMAIL", "fixture@example.invalid")
            .env("GIT_COMMITTER_NAME", "Disposable Fixture")
            .env("GIT_COMMITTER_EMAIL", "fixture@example.invalid")
            .env("GIT_AUTHOR_DATE", "2026-12-07T12:00:00Z")
            .env("GIT_COMMITTER_DATE", "2026-12-07T12:00:00Z")
            .output().unwrap()
    };
    let git = |args: &[&str]| checked(invoke(stock, &repo, args));
    git(&["init", "-q", "-b", "main", &format!("--object-format={format}")]);
    git(&["config", "--local", "core.autocrlf", "false"]);
    let paths = ["outside.txt", "sub/one file.txt", "sub/dir/a.txt",
        "sub/dir/b.txt", "sub/dir-other/a.txt", "sub/other.txt"];
    for path in paths {
        fs::write(repo.join(path), b"base\n").unwrap();
    }
    git(&["add", "--", "."]);
    let tree = String::from_utf8(git(&["write-tree"])).unwrap();
    let tip = String::from_utf8(git(&[
        "-c", "commit.gpgSign=false", "commit-tree", tree.trim_end(), "-m", "Base",
    ])).unwrap();
    git(&["update-ref", "refs/heads/main", tip.trim_end()]);
    for path in paths {
        fs::write(repo.join(path), b"base\nchange\n").unwrap();
    }
    git(&["add", "--", "sub/dir/a.txt", "sub/dir-other/a.txt"]);

    let snapshot = || {
        let metadata = [".git/HEAD", ".git/index", ".git/config", ".git/refs/heads/main"]
            .map(|path| fs::read(repo.join(path)).unwrap());
        (metadata, paths.map(|path| fs::read(repo.join(path)).unwrap()))
    };
    let compare = |args: &[&str], expected: &str| {
        let before = snapshot();
        let oracle = invoke(stock, &nested, args);
        assert!(oracle.status.success() && oracle.stderr.is_empty(), "{format}: {args:?}: {oracle:?}");
        assert_eq!(oracle.stdout, expected.as_bytes(), "{format}: stock {args:?}");
        let actual = invoke(native, &nested, args);
        assert!(actual.status.success() && actual.stderr.is_empty(), "{format}: {args:?}: {actual:?}");
        assert_eq!(actual.stdout, oracle.stdout, "{format}: native {args:?}");
        assert_eq!(snapshot(), before);
    };
    let directory = "M  sub/dir/a.txt\n M sub/dir/b.txt\n";
    let nested_all = concat!(
        "M  sub/dir-other/a.txt\nM  sub/dir/a.txt\n M sub/dir/b.txt\n",
        " M \"sub/one file.txt\"\n M sub/other.txt\n",
    );
    for (selector, lf, diff_lf) in [
        ("one file.txt", " M \"sub/one file.txt\"\n", ""),
        ("dir", directory, "1\t0\tsub/dir/a.txt\n"),
        ("dir/", directory, "1\t0\tsub/dir/a.txt\n"),
        ("missing", "", ""),
        (".", nested_all, "1\t0\tsub/dir-other/a.txt\n1\t0\tsub/dir/a.txt\n"),
        ("dir/a.txt/", "", ""),
    ] {
        let nul = lf.replace('"', "").replace('\n', "\0");
        let diff_nul = diff_lf.replace('\n', "\0");
        compare(&["status", "--porcelain=v1", "-uno", "--", selector], lf);
        compare(&["status", "--porcelain=v1", "-uno", "-z", "--", selector], &nul);
        compare(&["diff", "--cached", "--numstat", "--no-renames", "--", selector], diff_lf);
        compare(&["diff", "--cached", "--numstat", "--no-renames", "-z", "--", selector], &diff_nul);
    }
    for args in [
        &["status", "--porcelain=v1", "-uno", "--", "dir/*"][..],
        &["status", "--porcelain=v1", "-uno", "--", "../outside.txt"][..],
        &["status", "--porcelain=v1", "-uno", "--", ".git"][..],
        &["status", "--porcelain=v1", "-uno", "--", "dir", "other.txt"][..],
        &["status", "--porcelain=v1", "--", "dir"][..],
        &["status", "--porcelain=v2", "-uno", "--", "dir"][..],
    ] {
        let before = snapshot();
        let refused = invoke(native, &nested, args);
        assert!(!refused.status.success() && refused.stdout.is_empty() && !refused.stderr.is_empty(),
            "{format}: {args:?}: {refused:?}");
        assert_eq!(snapshot(), before);
    }
    println!("{format}: 24 nested literal stock comparisons and 6 empty-output refusals");
}


fn status_v1_branch_framing_fixture(stock: &Path, native: &Path, root: &Path, format: &str) {
    let scope = root.join(format);
    let repo = scope.join("repo");
    let nested = repo.join("sub");
    fs::create_dir_all(&nested).unwrap();
    fs::create_dir_all(scope.join("xdg/git")).unwrap();
    let invoke = |exe: &Path, cwd: &Path, args: &[&str]| {
        command(exe, cwd, &scope, args)
            .env("GIT_CONFIG_GLOBAL", if cfg!(windows) { "NUL" } else { "/dev/null" })
            .env("XDG_CONFIG_HOME", scope.join("xdg"))
            .env("GIT_AUTHOR_NAME", "Disposable Fixture")
            .env("GIT_AUTHOR_EMAIL", "fixture@example.invalid")
            .env("GIT_COMMITTER_NAME", "Disposable Fixture")
            .env("GIT_COMMITTER_EMAIL", "fixture@example.invalid")
            .output().unwrap()
    };
    let git = |args: &[&str]| checked(invoke(stock, &repo, args));
    let snapshot = || {
        [".git/index", ".git/HEAD", ".git/config", ".git/refs/heads/main",
         ".git/refs/remotes/fixture/main", "root.txt", "sub/inside.txt", "sub/new file.txt"]
            .map(|name| match fs::read(repo.join(name)) {
                Ok(bytes) => Some(bytes),
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => None,
                Err(error) => panic!("{name}: {error}"),
            })
    };
    let compare = |cwd: &Path, args: &[&str], expected: &[u8]| {
        let before = snapshot();
        let oracle = invoke(stock, cwd, args);
        assert!(oracle.status.success() && oracle.stderr.is_empty(), "{format}: {args:?}: {oracle:?}");
        assert_eq!(oracle.stdout, expected, "{format}: stock {args:?}");
        let actual = invoke(native, cwd, args);
        assert!(actual.status.success() && actual.stderr.is_empty(), "{format}: {args:?}: {actual:?}");
        assert_eq!(actual.stdout, oracle.stdout, "{format}: native {args:?}");
        assert_eq!(snapshot(), before);
    };
    let line = ["status", "--porcelain=v1", "--branch"];
    let nul = ["status", "--porcelain=v1", "--branch", "-z"];
    let short_nul = ["status", "--short", "--branch", "-z"];

    git(&["init", "-q", "-b", "main", &format!("--object-format={format}")]);
    git(&["config", "--local", "core.autocrlf", "false"]);
    compare(&repo, &line, b"## No commits yet on main\n");
    compare(&repo, &nul, b"## No commits yet on main\0");
    compare(&repo, &short_nul, b"## No commits yet on main\0");

    fs::write(repo.join("root.txt"), b"base\n").unwrap();
    fs::write(nested.join("inside.txt"), b"base\n").unwrap();
    git(&["add", "--", "root.txt", "sub/inside.txt"]);
    git(&["commit", "-qm", "Base"]);
    fs::write(repo.join("root.txt"), b"changed\n").unwrap();
    fs::write(nested.join("new file.txt"), b"untracked\n").unwrap();

    compare(&nested, &line, b"## main\n M root.txt\n?? \"sub/new file.txt\"\n");
    compare(&nested, &nul, b"## main\0 M root.txt\0?? sub/new file.txt\0");
    compare(&nested, &short_nul, b"## main\0 M root.txt\0?? sub/new file.txt\0");
    compare(&nested, &["status", "-z", "-b", "-s", "-uno"], b"## main\0 M root.txt\0");
    compare(&nested, &["status", "--short", "--branch"],
        b"## main\n M ../root.txt\n?? \"new file.txt\"\n");

    git(&["config", "--local", "remote.fixture.fetch", "+refs/heads/*:refs/remotes/fixture/*"]);
    git(&["config", "--local", "branch.main.remote", "fixture"]);
    git(&["config", "--local", "branch.main.merge", "refs/heads/main"]);
    git(&["update-ref", "refs/remotes/fixture/main", "HEAD"]);
    git(&["commit", "-qm", "Advance local tip", "--allow-empty"]);
    compare(&nested, &line, b"## main...fixture/main [ahead 1]\n M root.txt\n?? \"sub/new file.txt\"\n");
    compare(&nested, &nul, b"## main...fixture/main [ahead 1]\0 M root.txt\0?? sub/new file.txt\0");
    compare(&nested, &short_nul, b"## main...fixture/main [ahead 1]\0 M root.txt\0?? sub/new file.txt\0");

    git(&["switch", "-q", "--detach", "HEAD"]);
    compare(&repo, &line, b"## HEAD (no branch)\n M root.txt\n?? \"sub/new file.txt\"\n");
    compare(&repo, &nul, b"## HEAD (no branch)\0 M root.txt\0?? sub/new file.txt\0");
    compare(&repo, &short_nul, b"## HEAD (no branch)\0 M root.txt\0?? sub/new file.txt\0");

    for args in [
        &["status", "--short", "-z"][..],
        &["status", "--short", "--branch", "-z", "--porcelain=v1"][..],
        &["status", "--porcelain=v1", "--branch", "--no-ahead-behind"][..],
    ] {
        let before = snapshot();
        let refused = invoke(native, &repo, args);
        assert!(!refused.status.success() && refused.stdout.is_empty() && !refused.stderr.is_empty(),
            "{format}: {args:?}: {refused:?}");
        assert_eq!(snapshot(), before);
    }
    println!("{format}: 14 status branch byte comparisons and 3 refusals with unchanged metadata");
}


fn status_local_upstream_fixture(stock: &Path, native: &Path, root: &Path, format: &str) {
    let scope = root.join(format);
    let repo = scope.join("repo");
    fs::create_dir_all(&repo).unwrap();
    fs::create_dir_all(scope.join("xdg/git")).unwrap();
    let invoke = |exe: &Path, args: &[&str]| {
        command(exe, &repo, &scope, args)
            .env("GIT_CONFIG_GLOBAL", if cfg!(windows) { "NUL" } else { "/dev/null" })
            .env("XDG_CONFIG_HOME", scope.join("xdg"))
            .env("GIT_AUTHOR_NAME", "Disposable Fixture")
            .env("GIT_AUTHOR_EMAIL", "fixture@example.invalid")
            .env("GIT_COMMITTER_NAME", "Disposable Fixture")
            .env("GIT_COMMITTER_EMAIL", "fixture@example.invalid")
            .env("GIT_AUTHOR_DATE", "2026-12-07T12:00:00Z")
            .env("GIT_COMMITTER_DATE", "2026-12-07T12:00:00Z")
            .output().unwrap()
    };
    let git = |args: &[&str]| checked(invoke(stock, args));
    let output_id = |args: &[&str]| String::from_utf8(git(args)).unwrap().trim_end().to_owned();
    git(&["init", "-q", "-b", "main", &format!("--object-format={format}")]);
    git(&["config", "--local", "branch.main.remote", "."]);
    git(&["config", "--local", "branch.main.merge", "refs/heads/upstream"]);
    git(&["read-tree", "--empty"]);
    let tree = output_id(&["write-tree"]);
    let empty_payload = scope.join("empty-tree-payload");
    fs::write(&empty_payload, b"").unwrap();
    let stored_tree = output_id(&[
        "hash-object", "-w", "-t", "tree", "--", empty_payload.to_str().unwrap(),
    ]);
    let canonical_tree = if format == "sha1" {
        "4b825dc642cb6eb9a060e54bf8d69288fbee4904"
    } else {
        "6ef19b41225c5369f1c104d45d8d85efa9b057b53b14b4b9b939dd74decc5321"
    };
    assert_eq!(stored_tree, canonical_tree, "{format}: materialized tree identity");
    assert_eq!(tree, stored_tree, "{format}: index tree identity");
    let (directory, name) = stored_tree.split_at(2);
    let stored_object = repo.join(".git/objects").join(directory).join(name);
    assert!(fs::metadata(stored_object).unwrap().len() > 0, "{format}: stored tree is absent");
    assert!(git(&["cat-file", "tree", &stored_tree]).is_empty(), "{format}: tree payload is not empty");
    let base = output_id(&["-c", "commit.gpgSign=false", "commit-tree", &tree, "-m", "Base"]);
    let commit = |message| {
        output_id(&["-c", "commit.gpgSign=false", "commit-tree", &tree, "-p", &base, "-m", message])
    };
    let ahead = commit("Advance main");
    let later = commit("Advance upstream");

    let short = ["status", "--short", "--branch"];
    let nul = ["status", "--porcelain=v1", "--branch", "-z"];
    let v2 = ["status", "--porcelain=v2", "--branch"];
    let fast = ["status", "--porcelain=v2", "--branch", "--no-ahead-behind"];
    let snapshot = || {
        ["HEAD", "index", "config", "refs/heads/main", "refs/heads/upstream", "refs/tags/upstream"]
            .map(|name| match fs::read(repo.join(".git").join(name)) {
                Ok(bytes) => Some(bytes),
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => None,
                Err(error) => panic!("{name}: {error}"),
            })
    };
    let compare = |args: &[&str], expected: &[u8]| {
        let before = snapshot();
        let oracle = invoke(stock, args);
        assert!(oracle.status.success() && oracle.stderr.is_empty(), "{format}: {args:?}: {oracle:?}");
        assert_eq!(oracle.stdout, expected, "{format}: stock {args:?}");
        let actual = invoke(native, args);
        assert!(actual.status.success() && actual.stderr.is_empty(), "{format}: {args:?}: {actual:?}");
        assert_eq!(actual.stdout, oracle.stdout, "{format}: native {args:?}");
        assert_eq!(snapshot(), before);
    };
    let refuse = |args: &[&str]| {
        let before = snapshot();
        let actual = invoke(native, args);
        assert!(!actual.status.success() && actual.stdout.is_empty() && !actual.stderr.is_empty(),
            "{format}: {args:?}: {actual:?}");
        assert_eq!(snapshot(), before);
    };

    for args in [&short[..], &v2] {
        refuse(args);
    }
    for (main, upstream, suffix, counts, fast_counts) in [
        (&base, None, " [gone]", "", ""),
        (&base, Some(&base), "", "# branch.ab +0 -0\n", "# branch.ab +0 -0\n"),
        (&ahead, Some(&base), " [ahead 1]", "# branch.ab +1 -0\n", "# branch.ab +? -?\n"),
        (&ahead, Some(&later), " [ahead 1, behind 1]", "# branch.ab +1 -1\n", "# branch.ab +? -?\n"),
        (&base, Some(&later), " [behind 1]", "# branch.ab +0 -1\n", "# branch.ab +? -?\n"),
    ] {
        git(&["update-ref", "refs/heads/main", main]);
        if let Some(upstream) = upstream {
            git(&["update-ref", "refs/heads/upstream", upstream]);
        }
        let short_record = format!("## main...upstream{suffix}");
        compare(&short, format!("{short_record}\n").as_bytes());
        compare(&nul, format!("{short_record}\0").as_bytes());
        let v2_header = format!("# branch.oid {main}\n# branch.head main\n# branch.upstream upstream\n");
        compare(&v2, format!("{v2_header}{counts}").as_bytes());
        compare(&fast, format!("{v2_header}{fast_counts}").as_bytes());
    }
    git(&["tag", "upstream", &later]);
    for args in [&short[..], &nul, &v2, &fast] {
        refuse(args);
    }
    println!("{format}: 20 local upstream stock comparisons and 6 refusals with unchanged metadata");
}


fn status_no_ahead_behind_fixture(stock: &Path, native: &Path, root: &Path, format: &str) {
    let scope = root.join(format);
    let repo = scope.join("repo");
    fs::create_dir_all(&repo).unwrap();
    fs::create_dir_all(scope.join("xdg/git")).unwrap();
    let invoke = |exe: &Path, args: &[&str]| {
        command(exe, &repo, &scope, args)
            .env("GIT_CONFIG_GLOBAL", if cfg!(windows) { "NUL" } else { "/dev/null" })
            .env("XDG_CONFIG_HOME", scope.join("xdg"))
            .env("GIT_AUTHOR_NAME", "Disposable Fixture")
            .env("GIT_AUTHOR_EMAIL", "fixture@example.invalid")
            .env("GIT_COMMITTER_NAME", "Disposable Fixture")
            .env("GIT_COMMITTER_EMAIL", "fixture@example.invalid")
            .output().unwrap()
    };
    let git = |args: &[&str]| checked(invoke(stock, args));
    git(&["init", "-q", "-b", "main", &format!("--object-format={format}")]);
    let snapshot = || ["index", "HEAD", "refs/heads/main", "refs/remotes/fixture/main", "config"]
        .map(|name| match fs::read(repo.join(".git").join(name)) {
            Ok(bytes) => Some(bytes),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => None,
            Err(error) => panic!("{error}"),
        });
    let compare = |args: &[&str], ahead_behind: Option<&str>| {
        let before = snapshot();
        let expected = checked(invoke(stock, args));
        let actual = invoke(native, args);
        assert!(actual.status.success() && actual.stderr.is_empty(), "{format}: {args:?}: {actual:?}");
        assert_eq!(actual.stdout, expected, "{format}: {args:?}");
        assert_eq!(snapshot(), before);
        let text = std::str::from_utf8(&actual.stdout).unwrap();
        let separator = if args.contains(&"-z") { '\0' } else { '\n' };
        assert_eq!(text.split(separator).find(|line| line.starts_with("# branch.ab ")), ahead_behind);
    };
    let opt_out = ["status", "--porcelain=v2", "--branch", "--no-ahead-behind", "-uno"];
    let opt_out_nul = ["status", "--porcelain=v2", "--branch", "--no-ahead-behind", "-uno", "-z"];
    let default = ["status", "--porcelain=v2", "--branch", "-uno"];
    compare(&opt_out, None);
    git(&["commit", "-qm", "Initial", "--allow-empty"]);
    compare(&opt_out, None);
    git(&["config", "--local", "remote.fixture.fetch", "+refs/heads/*:refs/remotes/fixture/*"]);
    git(&["config", "--local", "branch.main.remote", "fixture"]);
    git(&["config", "--local", "branch.main.merge", "refs/heads/main"]);
    compare(&opt_out, None);
    git(&["update-ref", "refs/remotes/fixture/main", "HEAD"]);
    compare(&opt_out, Some("# branch.ab +0 -0"));
    compare(&opt_out_nul, Some("# branch.ab +0 -0"));
    git(&["commit", "-qm", "Advance local tip", "--allow-empty"]);
    compare(&opt_out, Some("# branch.ab +? -?"));
    compare(&opt_out_nul, Some("# branch.ab +? -?"));
    compare(&default, Some("# branch.ab +1 -0"));
    git(&["switch", "-q", "--orphan", "unborn"]);
    git(&["config", "--local", "branch.unborn.remote", "fixture"]);
    git(&["config", "--local", "branch.unborn.merge", "refs/heads/main"]);
    compare(&opt_out, None);

    for args in [
        &["status", "--porcelain=v2", "--no-ahead-behind"][..],
        &["status", "--short", "--branch", "--no-ahead-behind"][..],
        &["status", "--porcelain=v2", "-z", "--branch", "--no-ahead-behind", "--no-renames"][..],
    ] {
        let before = snapshot();
        let refused = invoke(native, args);
        assert!(!refused.status.success() && refused.stdout.is_empty(), "{format}: {args:?}: {refused:?}");
        assert_eq!(snapshot(), before);
    }
    println!("{format}: 9 branch byte comparisons and 3 empty-output refusals with unchanged metadata");
}

fn status_show_stash_fixture(stock: &Path, native: &Path, root: &Path, format: &str) {
    let scope = root.join(format);
    let repo = scope.join("repo");
    fs::create_dir_all(&repo).unwrap();
    fs::create_dir_all(scope.join("xdg/git")).unwrap();
    let invoke = |exe: &Path, args: &[&str]| {
        command(exe, &repo, &scope, args)
            .env("GIT_CONFIG_GLOBAL", if cfg!(windows) { "NUL" } else { "/dev/null" })
            .env("XDG_CONFIG_HOME", scope.join("xdg"))
            .env("GIT_AUTHOR_NAME", "Disposable Fixture")
            .env("GIT_AUTHOR_EMAIL", "fixture@example.invalid")
            .env("GIT_COMMITTER_NAME", "Disposable Fixture")
            .env("GIT_COMMITTER_EMAIL", "fixture@example.invalid")
            .output().unwrap()
    };
    let git = |args: &[&str]| checked(invoke(stock, args));
    git(&["init", "-q", "-b", "main", &format!("--object-format={format}")]);
    fs::write(repo.join("file.txt"), b"baseline\n").unwrap();
    git(&["add", "--", "file.txt"]);
    git(&["commit", "-qm", "Stash count fixture"]);

    let log = repo.join(".git/logs/refs/stash");
    let snapshot = || ["file.txt", ".git/index", ".git/HEAD", ".git/config",
        ".git/refs/heads/main", ".git/refs/remotes/fixture/main", ".git/refs/stash",
        ".git/logs/refs/stash"]
        .map(|name| match fs::read(repo.join(name)) {
            Ok(bytes) => Some(bytes),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => None,
            Err(error) => panic!("{error}"),
        });
    let compare = |args: &[&str], header: Option<&str>| {
        let before = snapshot();
        let expected = checked(invoke(stock, args));
        let actual = invoke(native, args);
        assert!(actual.status.success() && actual.stderr.is_empty(), "{format}: {args:?}: {actual:?}");
        assert_eq!(actual.stdout, expected, "{format}: {args:?}");
        assert_eq!(snapshot(), before);
        let separator = if args.contains(&"-z") { '\0' } else { '\n' };
        let output = std::str::from_utf8(&actual.stdout).unwrap();
        assert_eq!(output.split(separator).find(|line| line.starts_with("# stash ")), header);
        actual.stdout
    };
    let refuse = |args: &[&str]| {
        let before = snapshot();
        let actual = invoke(native, args);
        assert!(!actual.status.success() && actual.stdout.is_empty(), "{format}: {args:?}: {actual:?}");
        assert_eq!(snapshot(), before);
    };

    let text = ["status", "--porcelain=v2", "--branch", "--show-stash", "-uno"];
    let nul = ["status", "--porcelain=v2", "--branch", "--show-stash", "-uno", "-z"];
    let ordinary = ["status", "--porcelain=v2", "--branch", "-uno"];
    let combined = ["status", "--porcelain=v2", "--branch", "--show-stash", "--no-ahead-behind", "-uno"];
    let combined_nul = ["status", "--porcelain=v2", "--branch", "--show-stash", "--no-ahead-behind", "-uno", "-z"];
    let compare_combined = |args: &[&str], header: Option<&str>, ahead_behind: Option<&str>| {
        let output = compare(args, header);
        let separator = if args.contains(&"-z") { '\0' } else { '\n' };
        let text = std::str::from_utf8(&output).unwrap();
        assert_eq!(text.split(separator).find(|line| line.starts_with("# branch.ab ")), ahead_behind);
    };
    compare(&text, None);
    compare_combined(&combined, None, None);
    fs::write(repo.join("file.txt"), b"first saved edit\n").unwrap();
    git(&["stash", "push", "-qm", "first"]);
    compare(&text, Some("# stash 1"));
    fs::write(repo.join("file.txt"), b"second saved edit\n").unwrap();
    git(&["stash", "push", "-qm", "second"]);
    fs::write(repo.join("file.txt"), b"visible unstashed edit\n").unwrap();
    compare(&text, Some("# stash 2"));
    compare(&nul, Some("# stash 2"));
    compare(&ordinary, None);
    compare(&["status", "--porcelain=v2", "--branch", "--show-stash", "--no-show-stash", "-uno"], None);

    compare_combined(&combined, Some("# stash 2"), None);
    compare_combined(&combined_nul, Some("# stash 2"), None);
    git(&["config", "--local", "remote.fixture.fetch", "+refs/heads/*:refs/remotes/fixture/*"]);
    git(&["config", "--local", "branch.main.remote", "fixture"]);
    git(&["config", "--local", "branch.main.merge", "refs/heads/main"]);
    git(&["update-ref", "refs/remotes/fixture/main", "HEAD"]);
    compare_combined(&combined, Some("# stash 2"), Some("# branch.ab +0 -0"));
    compare_combined(&combined_nul, Some("# stash 2"), Some("# branch.ab +0 -0"));
    git(&["commit", "--allow-empty", "-qm", "Advance local tip"]);
    compare_combined(&combined, Some("# stash 2"), Some("# branch.ab +? -?"));
    compare_combined(&combined_nul, Some("# stash 2"), Some("# branch.ab +? -?"));

    let valid = fs::read(&log).unwrap();
    fs::rename(&log, scope.join("saved-stash-log")).unwrap();
    compare(&text, None);
    fs::write(&log, b"").unwrap();
    compare(&nul, None);
    fs::write(&log, &valid[..valid.len() - 1]).unwrap();
    refuse(&text);
    refuse(&combined);
    compare(&ordinary, None);
    let first = valid.iter().position(|byte| *byte == b'\n').unwrap() + 1;
    fs::write(&log, &valid[..first]).unwrap();
    refuse(&nul);
    refuse(&combined_nul);
    fs::write(&log, vec![b' '; 64 * 1024 + 1]).unwrap();
    refuse(&text);
    refuse(&["status", "--porcelain=v2", "--show-stash", "-uno"]);
    refuse(&["status", "--porcelain=v2", "--branch", "--no-ahead-behind", "--no-show-stash", "-uno"]);
    refuse(&["status", "--porcelain=v2", "--branch", "--no-ahead-behind", "--show-stash", "-z", "--find-renames=100%", "-uno"]);

    println!("{format}: 16 stash status byte comparisons and 8 empty-output refusals passed with unchanged metadata");
}

fn status_v2_linked_detached_head_fixture(stock: &Path, native: &Path, root: &Path, format: &str) {
    let scope = root.join(format);
    let primary = scope.join("a");
    let linked = scope.join("b");
    let nested = linked.join("sub");
    let xdg = scope.join("xdg");
    fs::create_dir_all(primary.join("sub")).unwrap();
    fs::create_dir_all(xdg.join("git")).unwrap();
    let invoke = |exe: &Path, cwd: &Path, args: &[&str]| {
        command(exe, cwd, &scope, args)
            .env("GIT_CONFIG_GLOBAL", if cfg!(windows) { "NUL" } else { "/dev/null" })
            .env("XDG_CONFIG_HOME", &xdg)
            .env("GIT_AUTHOR_NAME", "Disposable Fixture")
            .env("GIT_AUTHOR_EMAIL", "fixture@example.invalid")
            .env("GIT_COMMITTER_NAME", "Disposable Fixture")
            .env("GIT_COMMITTER_EMAIL", "fixture@example.invalid")
            .env("GIT_AUTHOR_DATE", "2026-12-07T12:00:00Z")
            .env("GIT_COMMITTER_DATE", "2026-12-07T12:00:00Z")
            .stdin(std::process::Stdio::null())
            .output().unwrap()
    };
    let git = |args: &[&str]| checked(invoke(stock, &primary, args));
    let id = |args: &[&str]| String::from_utf8(git(args)).unwrap().trim_end().to_owned();

    git(&["init", "-q", "-b", "main", &format!("--object-format={format}")]);
    git(&["config", "--local", "core.autocrlf", "false"]);
    fs::write(primary.join("sub/keep.txt"), b"detached revision\n").unwrap();
    git(&["add", "--", "sub/keep.txt"]);
    let tree = id(&["write-tree"]);
    let detached = id(&["-c", "commit.gpgSign=false", "commit-tree", &tree, "-m", "Detached fixture"]);
    git(&["update-ref", "refs/heads/main", &detached]);
    git(&["worktree", "add", "-q", "--detach", linked.to_str().unwrap(), &detached]);

    fs::write(primary.join("sub/keep.txt"), b"advanced primary\n").unwrap();
    git(&["add", "--", "sub/keep.txt"]);
    let tree = id(&["write-tree"]);
    let advanced = id(&[
        "-c", "commit.gpgSign=false", "commit-tree", &tree, "-p", &detached, "-m", "Advance primary",
    ]);
    assert_ne!(advanced, detached);
    git(&["update-ref", "refs/heads/main", &advanced]);
    git(&["update-ref", "refs/heads/upstream", &detached]);
    git(&["config", "--local", "branch.main.remote", "."]);
    git(&["config", "--local", "branch.main.merge", "refs/heads/upstream"]);

    let pointer = fs::read_to_string(linked.join(".git")).unwrap();
    let admin = Path::new(pointer.trim_end().strip_prefix("gitdir: ").unwrap());
    assert_eq!(fs::read_to_string(admin.join("HEAD")).unwrap().trim_end(), detached);
    let paths = [
        primary.join(".git/HEAD"), primary.join(".git/index"), primary.join(".git/config"),
        primary.join(".git/refs/heads/main"), primary.join(".git/refs/heads/upstream"),
        primary.join("sub/keep.txt"), linked.join(".git"), admin.join("HEAD"), admin.join("index"),
        admin.join("commondir"), admin.join("gitdir"), nested.join("keep.txt"),
    ];
    let snapshot = || paths.iter().map(|path| fs::read(path).unwrap()).collect::<Vec<_>>();
    let before = snapshot();
    let text = format!("# branch.oid {detached}\n# branch.head (detached)\n");
    let nul = format!("# branch.oid {detached}\0# branch.head (detached)\0");
    for (flags, expected) in [
        (&["--branch"][..], text.as_bytes()),
        (&["--branch", "-z"][..], nul.as_bytes()),
        (&[][..], b"".as_slice()),
        (&["-z"][..], b"".as_slice()),
    ] {
        let mut args = vec!["status", "--porcelain=v2", "-uno"];
        args.extend_from_slice(flags);
        for exe in [stock, native] {
            let output = invoke(exe, &nested, &args);
            assert!(output.status.success() && output.stderr.is_empty(), "{format}: {output:?}");
            assert_eq!(output.stdout, expected, "{format}: {exe:?} {args:?}");
            assert_eq!(snapshot(), before, "{format}: status changed fixture state");
        }
    }
}

fn status_v2_linked_local_upstream_fixture(stock: &Path, native: &Path, root: &Path, format: &str) {
    let scope = root.join(format);
    let primary = scope.join("a");
    let linked = scope.join("b");
    let nested = linked.join("sub");
    let xdg = scope.join("xdg");
    fs::create_dir_all(primary.join("sub")).unwrap();
    fs::create_dir_all(xdg.join("git")).unwrap();
    let invoke = |exe: &Path, cwd: &Path, args: &[&str]| {
        command(exe, cwd, &scope, args)
            .env("GIT_CONFIG_GLOBAL", if cfg!(windows) { "NUL" } else { "/dev/null" })
            .env("XDG_CONFIG_HOME", &xdg)
            .env("GIT_AUTHOR_NAME", "Disposable Fixture")
            .env("GIT_AUTHOR_EMAIL", "fixture@example.invalid")
            .env("GIT_COMMITTER_NAME", "Disposable Fixture")
            .env("GIT_COMMITTER_EMAIL", "fixture@example.invalid")
            .env("GIT_AUTHOR_DATE", "2026-12-07T12:00:00Z")
            .env("GIT_COMMITTER_DATE", "2026-12-07T12:00:00Z")
            .stdin(std::process::Stdio::null())
            .output().unwrap()
    };
    let git = |args: &[&str]| checked(invoke(stock, &primary, args));
    let id = |args: &[&str]| String::from_utf8(git(args)).unwrap().trim_end().to_owned();

    git(&["init", "-q", "-b", "main", &format!("--object-format={format}")]);
    git(&["config", "--local", "core.autocrlf", "false"]);
    fs::write(primary.join("sub/keep.txt"), b"shared content\n").unwrap();
    git(&["add", "--", "sub/keep.txt"]);
    let tree = id(&["write-tree"]);
    let common = id(&["-c", "commit.gpgSign=false", "commit-tree", &tree, "-m", "Common fixture"]);
    let child = |tree: &str, message: &str| {
        id(&["-c", "commit.gpgSign=false", "commit-tree", tree, "-p", &common, "-m", message])
    };
    let topic = child(&tree, "Linked topic");
    let upstream = child(&tree, "Linked upstream");
    git(&["update-ref", "refs/heads/main", &common]);
    git(&["update-ref", "refs/heads/linked-upstream", &upstream]);
    git(&["worktree", "add", "-q", "-b", "topic", linked.to_str().unwrap(), &topic]);
    git(&["config", "--local", "branch.topic.remote", "."]);
    git(&["config", "--local", "branch.topic.merge", "refs/heads/linked-upstream"]);

    fs::write(primary.join("sub/keep.txt"), b"advanced primary\n").unwrap();
    git(&["add", "--", "sub/keep.txt"]);
    let main = child(&id(&["write-tree"]), "Advance primary");
    git(&["update-ref", "refs/heads/main", &main]);
    git(&["update-ref", "refs/heads/primary-upstream", &common]);
    git(&["config", "--local", "branch.main.remote", "."]);
    git(&["config", "--local", "branch.main.merge", "refs/heads/primary-upstream"]);

    let pointer = fs::read_to_string(linked.join(".git")).unwrap();
    let admin = Path::new(pointer.trim_end().strip_prefix("gitdir: ").unwrap());
    assert_eq!(fs::read_to_string(admin.join("HEAD")).unwrap().trim_end(), "ref: refs/heads/topic");
    let paths = [
        primary.join(".git/HEAD"), primary.join(".git/index"), primary.join(".git/config"),
        primary.join(".git/refs/heads/main"), primary.join(".git/refs/heads/primary-upstream"),
        primary.join(".git/refs/heads/topic"), primary.join(".git/refs/heads/linked-upstream"),
        primary.join("sub/keep.txt"), linked.join(".git"), admin.join("HEAD"), admin.join("index"),
        admin.join("commondir"), admin.join("gitdir"), nested.join("keep.txt"),
    ];
    let snapshot = || paths.iter().map(|path| fs::read(path).unwrap()).collect::<Vec<_>>();
    let before = snapshot();
    for (flags, delimiter) in [(&[][..], '\n'), (&["-z"][..], '\0')] {
        let mut args = vec!["status", "--porcelain=v2", "--branch", "-uno"];
        args.extend_from_slice(flags);
        let expected = format!(
            "# branch.oid {topic}{delimiter}# branch.head topic{delimiter}\
             # branch.upstream linked-upstream{delimiter}# branch.ab +1 -1{delimiter}"
        );
        for exe in [stock, native] {
            let output = invoke(exe, &nested, &args);
            assert!(output.status.success() && output.stderr.is_empty(), "{format}: {output:?}");
            assert_eq!(output.stdout, expected.as_bytes(), "{format}: {exe:?} {args:?}");
            assert_eq!(snapshot(), before, "{format}: status changed fixture state");
        }
    }
}

fn status_v2_primary_fixture(stock: &Path, native: &Path, root: &Path, format: &str, mode: &str) {
    let clean = mode == "--status-v2-primary-empty";
    let nested = mode == "--status-v2-primary-nested";
    let scope = root.join(format);
    let repo = scope.join("repo");
    let xdg = scope.join("xdg");
    fs::create_dir_all(repo.join("nested")).unwrap();
    fs::create_dir_all(xdg.join("git")).unwrap();
    let invoke = |exe: &Path, cwd: &Path, args: &[&str]| {
        command(exe, cwd, &scope, args)
            .env("GIT_CONFIG_GLOBAL", if cfg!(windows) { "NUL" } else { "/dev/null" })
            .env("XDG_CONFIG_HOME", &xdg)
            .env("GIT_AUTHOR_NAME", "Disposable Fixture")
            .env("GIT_AUTHOR_EMAIL", "fixture@example.invalid")
            .env("GIT_COMMITTER_NAME", "Disposable Fixture")
            .env("GIT_COMMITTER_EMAIL", "fixture@example.invalid")
            .env("GIT_AUTHOR_DATE", "2026-12-07T12:00:00Z")
            .env("GIT_COMMITTER_DATE", "2026-12-07T12:00:00Z")
            .stdin(std::process::Stdio::null())
            .output().unwrap()
    };
    let stock_bytes = |args: &[&str]| checked(invoke(stock, &repo, args));
    let id = |args: &[&str]| String::from_utf8(stock_bytes(args)).unwrap().trim_end().to_owned();
    stock_bytes(&["init", "-q", "-b", "main", &format!("--object-format={format}")]);
    stock_bytes(&["config", "--local", "core.autocrlf", "false"]);
    stock_bytes(&["config", "--local", "core.filemode", "false"]);

    let path = "nested/spaced name.txt";
    // Materialize the empty tree so the same verified object is available to both readers.
    let empty_tree = id(&["hash-object", "-w", "-t", "tree", "--stdin"]);
    fs::write(repo.join(path), b"tracked fixture\n").unwrap();
    stock_bytes(&["add", "--", path]);
    let tree = if clean { id(&["write-tree"]) } else { empty_tree };
    let tip = id(&["-c", "commit.gpgSign=false", "commit-tree", &tree, "-m", "Fixture"]);
    stock_bytes(&["update-ref", "refs/heads/main", &tip]);

    let row = if clean {
        fs::write(repo.join("untracked.txt"), b"excluded fixture\n").unwrap();
        String::new()
    } else {
        let blob = id(&["rev-parse", ":nested/spaced name.txt"]);
        let zero = "0".repeat(blob.len());
        format!("1 A. N... 000000 100644 100644 {zero} {blob} {path}")
    };
    let cwd = if nested { repo.join("nested") } else { repo.clone() };
    let before = ref_inventory_snapshot(&scope);
    for (nul, terminator) in [(false, '\n'), (true, '\0')] {
        let mut args = vec!["status", "--porcelain=v2", "-uno"];
        if nul {
            args.push("-z");
        }
        let mut expected = if nested && !nul {
            row.strip_suffix(path).unwrap().to_owned() + "spaced name.txt"
        } else {
            row.clone()
        };
        if !expected.is_empty() {
            expected.push(terminator);
        }
        for exe in [stock, native] {
            let out = invoke(exe, &cwd, &args);
            assert_eq!(out.status.code(), Some(0), "{format}: {exe:?} {args:?} {out:?}");
            assert!(out.stderr.is_empty(), "{format}: {exe:?} {args:?} {out:?}");
            assert_eq!(out.stdout, expected.as_bytes(), "{format}: {exe:?} {args:?}");
            assert_eq!(ref_inventory_snapshot(&scope), before);
        }
    }
    let case = if nested {
        "subdirectory path spelling"
    } else if clean {
        "clean tracked, zero-byte stdout"
    } else {
        "staged name with a space"
    };
    println!("{format}: 2 primary porcelain v2 comparisons ({case}); fixture unchanged");
}

fn status_v2_linked_text_path_fixture(stock: &Path, native: &Path, root: &Path, format: &str) {
    let scope = root.join(format);
    let primary = scope.join("main");
    let linked = scope.join("side");
    let nested = linked.join("nested");
    let xdg = scope.join("xdg");
    fs::create_dir_all(primary.join("nested")).unwrap();
    fs::create_dir_all(xdg.join("git")).unwrap();
    let invoke = |exe: &Path, cwd: &Path, args: &[&str]| {
        command(exe, cwd, &scope, args)
            .env("GIT_CONFIG_GLOBAL", if cfg!(windows) { "NUL" } else { "/dev/null" })
            .env("XDG_CONFIG_HOME", &xdg)
            .env("GIT_AUTHOR_NAME", "Disposable Fixture")
            .env("GIT_AUTHOR_EMAIL", "fixture@example.invalid")
            .env("GIT_COMMITTER_NAME", "Disposable Fixture")
            .env("GIT_COMMITTER_EMAIL", "fixture@example.invalid")
            .env("GIT_AUTHOR_DATE", "2026-12-07T12:00:00Z")
            .env("GIT_COMMITTER_DATE", "2026-12-07T12:00:00Z")
            .stdin(std::process::Stdio::null())
            .output().unwrap()
    };
    let git = |cwd: &Path, args: &[&str]| checked(invoke(stock, cwd, args));
    let id = |args: &[&str]| String::from_utf8(git(&primary, args)).unwrap().trim_end().to_owned();
    git(&primary, &["init", "-q", "-b", "main", &format!("--object-format={format}")]);
    git(&primary, &["config", "--local", "core.autocrlf", "false"]);
    fs::write(primary.join("nested/edit.txt"), b"base\n").unwrap();
    git(&primary, &["add", "--", "nested/edit.txt"]);
    let tree = id(&["write-tree"]);
    let tip = id(&["-c", "commit.gpgSign=false", "commit-tree", &tree, "-m", "Linked status"]);
    git(&primary, &["update-ref", "refs/heads/main", &tip]);
    git(&primary, &["worktree", "add", "-q", "--detach", linked.to_str().unwrap()]);
    fs::write(nested.join("edit.txt"), b"staged\n").unwrap();
    git(&linked, &["add", "--", "nested/edit.txt"]);
    fs::write(nested.join("edit.txt"), b"working edit\n").unwrap();
    fs::write(nested.join("untracked.txt"), b"local\n").unwrap();
    fs::write(linked.join("outside.txt"), b"outside\n").unwrap();

    let pointer = fs::read_to_string(linked.join(".git")).unwrap();
    let admin = Path::new(pointer.trim_end().strip_prefix("gitdir: ").unwrap());
    let files = [
        primary.join(".git/index"), primary.join(".git/refs/heads/main"),
        linked.join(".git"), admin.join("HEAD"), admin.join("index"),
        nested.join("edit.txt"), nested.join("untracked.txt"), linked.join("outside.txt"),
    ];
    let snapshot = || files.iter().map(|path| fs::read(path).unwrap()).collect::<Vec<_>>();
    let original = snapshot();
    let head_blob = id(&["rev-parse", "HEAD:nested/edit.txt"]);
    let staged_blob = String::from_utf8(git(&linked, &["rev-parse", ":nested/edit.txt"])).unwrap();
    let row = format!("1 MM N... 100644 100644 100644 {head_blob} {}", staged_blob.trim_end());
    for (cwd, args, expected) in [
        (&nested, &["status", "--porcelain=v2"][..],
            format!("{row} edit.txt\n? untracked.txt\n? ../outside.txt\n")),
        (&linked, &["status", "--porcelain=v2"][..],
            format!("{row} nested/edit.txt\n? nested/untracked.txt\n? outside.txt\n")),
        (&nested, &["status", "--porcelain=v2", "-z"][..],
            format!("{row} nested/edit.txt\0? nested/untracked.txt\0? outside.txt\0")),
    ] {
        let oracle = invoke(stock, cwd, args);
        let actual = invoke(native, cwd, args);
        assert!(oracle.status.success() && oracle.stderr.is_empty(), "{format}: {oracle:?}");
        assert!(actual.status.success() && actual.stderr.is_empty(), "{format}: {actual:?}");
        assert_eq!(oracle.stdout, expected.as_bytes(), "{format}: stock {args:?}");
        assert_eq!(actual.stdout, oracle.stdout, "{format}: MRML {args:?}");
        assert_eq!(snapshot(), original, "{format}: status changed fixture state");
    }
}

fn status_unmerged_fixture(stock: &Path, native: &Path, root: &Path, format: &str) {
    let repo = root.join(format);
    fs::create_dir(&repo).unwrap();
    fs::create_dir_all(root.join("xdg/git")).unwrap();
    let invoke = |exe: &Path, args: &[&str]| {
        command(exe, &repo, root, args)
            .env("GIT_CONFIG_GLOBAL", if cfg!(windows) { "NUL" } else { "/dev/null" })
            .env("XDG_CONFIG_HOME", root.join("xdg"))
            .env("GIT_AUTHOR_NAME", "Disposable Fixture")
            .env("GIT_AUTHOR_EMAIL", "fixture@example.invalid")
            .env("GIT_COMMITTER_NAME", "Disposable Fixture")
            .env("GIT_COMMITTER_EMAIL", "fixture@example.invalid")
            .output().unwrap()
    };
    let git = |args: &[&str]| checked(invoke(stock, args));
    let write = |name, content: &str| fs::write(repo.join(name), content).unwrap();
    git(&["init", "-q", "-b", "main", &format!("--object-format={format}")]);
    git(&["config", "--local", "core.filemode", "false"]);
    write("a conflict.txt", "base content\n");
    write("b delete.txt", "base delete\n");
    write("z staged.txt", "base staged\n");
    git(&["add", "--", "."]);
    git(&["commit", "-qm", "Base"]);
    git(&["switch", "-qc", "other"]);
    write("a conflict.txt", "other content\n");
    write("c add.txt", "other added\n");
    git(&["rm", "-q", "--", "b delete.txt"]);
    git(&["add", "--", "."]);
    git(&["commit", "-qm", "Other"]);
    git(&["switch", "-q", "main"]);
    write("a conflict.txt", "main content\n");
    write("b delete.txt", "main delete\n");
    write("c add.txt", "main added\n");
    git(&["add", "--", "."]);
    git(&["commit", "-qm", "Main"]);
    assert_eq!(invoke(stock, &["merge", "--no-edit", "other"]).status.code(), Some(1));

    let oid = |spec: &str| String::from_utf8(git(&["rev-parse", spec])).unwrap().trim_end().to_owned();
    let base_a = oid(":1:a conflict.txt");
    let main_a = oid(":2:a conflict.txt");
    let other_a = oid(":3:a conflict.txt");
    let base_b = oid(":1:b delete.txt");
    let main_b = oid(":2:b delete.txt");
    let main_c = oid(":2:c add.txt");
    let other_c = oid(":3:c add.txt");
    let branch = oid("HEAD");
    let zero = "0".repeat(branch.len());
    let uu = format!("u UU N... 100644 100644 100644 100644 {base_a} {main_a} {other_a} a conflict.txt\0");
    let ud = format!("u UD N... 100644 100644 000000 100644 {base_b} {main_b} {zero} b delete.txt\0");
    let aa = format!("u AA N... 000000 100644 100644 100644 {zero} {main_c} {other_c} c add.txt\0");
    let snapshot = || ["index", "HEAD", "refs/heads/main", "MERGE_HEAD", "config"]
        .map(|name| fs::read(repo.join(".git").join(name)).unwrap());
    let compare = |args: &[&str], expected: &[u8]| {
        let before = snapshot();
        for exe in [stock, native] {
            let actual = invoke(exe, args);
            assert!(actual.status.success() && actual.stderr.is_empty(), "{format}: {actual:?}");
            assert_eq!(actual.stdout, expected, "{format}: {args:?}");
            assert_eq!(snapshot(), before);
        }
    };
    let refuse = |args: &[&str]| {
        let before = snapshot();
        let actual = invoke(native, args);
        assert!(!actual.status.success() && actual.stdout.is_empty(), "{format}: {actual:?}");
        assert_eq!(snapshot(), before);
    };
    let bare_flags = ["status", "--porcelain=v2", "-z", "-uno"];
    if !cfg!(target_os = "linux") {
        refuse(&bare_flags);
        refuse(&["status", "--porcelain=v2", "-z", "--no-renames"]);
        refuse(&["status", "--porcelain=v2", "-z", "--find-renames=100%"]);
        println!("{format}: three unsupported-platform conflict refusals with empty stdout");
        return;
    }
    compare(&bare_flags, format!("{uu}{ud}{aa}").as_bytes());

    write("z staged.txt", "changed staged\n");
    git(&["add", "--", "z staged.txt"]);
    let before = oid("HEAD:z staged.txt");
    let after = oid(":z staged.txt");
    let staged = format!("1 M. N... 100644 100644 100644 {before} {after} z staged.txt\0");
    write("untracked.txt", "not in index\n");
    let mixed = format!("{staged}{uu}{ud}{aa}? untracked.txt\0");
    compare(&["status", "--porcelain=v2", "-z"], mixed.as_bytes());
    fs::create_dir(repo.join("nested note")).unwrap();
    write("nested note/note.txt", "untracked under a directory\n");
    compare(
        &["status", "--porcelain=v2", "-z", "--branch", "--no-renames", "--untracked-files=all"],
        format!("# branch.oid {branch}\0# branch.head main\0{staged}{uu}{ud}{aa}? nested note/note.txt\0? untracked.txt\0").as_bytes(),
    );

    fs::remove_file(repo.join("b delete.txt")).unwrap();
    let absent = format!("u UD N... 100644 100644 000000 000000 {base_b} {main_b} {zero} b delete.txt\0");
    compare(&bare_flags, format!("{staged}{uu}{absent}{aa}").as_bytes());
    fs::create_dir(repo.join("b delete.txt")).unwrap();
    refuse(&bare_flags);
    fs::remove_dir(repo.join("b delete.txt")).unwrap();
    fs::rename(repo.join("a conflict.txt"), repo.join("A conflict.txt")).unwrap();
    refuse(&bare_flags);
    fs::rename(repo.join("A conflict.txt"), repo.join("a conflict.txt")).unwrap();
    refuse(&["status", "--porcelain=v2", "-uno"]);
    refuse(&["status", "--porcelain=v1", "-z", "-uno"]);
    refuse(&["status", "--porcelain=v2", "-z", "-uno", "--find-renames=100%"]);
    let merge_head = repo.join(".git/MERGE_HEAD");
    let original = fs::read(&merge_head).unwrap();
    fs::write(&merge_head, format!("{}\n{branch}\n", oid("other"))).unwrap();
    refuse(&bare_flags);
    fs::write(&merge_head, original).unwrap();
    git(&["update-index", "--index-version", "4"]);
    refuse(&bare_flags);
    println!("{format}: four unmerged status byte comparisons and seven empty-output refusals passed");
}

fn ref_inventory_snapshot(root: &Path) -> Vec<(std::path::PathBuf, Option<Vec<u8>>)> {
    fn visit(path: &Path, output: &mut Vec<(std::path::PathBuf, Option<Vec<u8>>)>) {
        let kind = fs::symlink_metadata(path).unwrap().file_type();
        assert!(!kind.is_symlink());
        if kind.is_dir() {
            output.push((path.into(), None));
            for entry in fs::read_dir(path).unwrap() {
                visit(&entry.unwrap().path(), output);
            }
        } else {
            assert!(kind.is_file());
            output.push((path.into(), Some(fs::read(path).unwrap())));
        }
    }
    let mut output = Vec::new();
    visit(root, &mut output);
    output.sort_unstable_by(|a, b| a.0.cmp(&b.0));
    output
}

fn show_ref_quiet_listing_fixture(
    stock: &Path, native: &Path, root: &Path, format: &str, mode: &str,
) {
    let repo = root.join(format);
    fs::create_dir(&repo).unwrap();
    let git = |args: &[&str]| -> String {
        let out = command(stock, &repo, &repo, args)
            .env("GIT_CONFIG_GLOBAL", if cfg!(windows) { "NUL" } else { "/dev/null" })
            .env("GIT_AUTHOR_NAME", "Fixture").env("GIT_AUTHOR_EMAIL", "fixture@example.invalid")
            .env("GIT_COMMITTER_NAME", "Fixture").env("GIT_COMMITTER_EMAIL", "fixture@example.invalid")
            .env("GIT_AUTHOR_DATE", "2026-12-07T12:00:00Z")
            .env("GIT_COMMITTER_DATE", "2026-12-07T12:00:00Z")
            .stdin(std::process::Stdio::null())
            .output().unwrap();
        String::from_utf8(checked(out)).unwrap().trim_end().to_owned()
    };
    git(&["init", "-q", "-b", "main", &format!("--object-format={format}")]);
    fs::write(repo.join("tracked"), b"fixture\n").unwrap();
    git(&["add", "--", "tracked"]);
    let tree = git(&["write-tree"]);
    let packed = git(&["commit-tree", &tree, "-m", "Packed"]);
    git(&["update-ref", "refs/heads/main", &packed]);
    git(&["update-ref", "refs/tags/packed", &packed]);
    if mode == "--show-ref-same-name" {
        git(&["update-ref", "refs/heads/shared", &packed]);
    }
    git(&["pack-refs", "--all", "--prune"]);
    let loose = git(&["commit-tree", &tree, "-p", &packed, "-m", "Loose"]);
    git(&["update-ref", "refs/heads/topic/loose", &loose]);
    git(&["update-ref", "refs/tags/loose", &loose]);
    assert!(repo.join(".git/packed-refs").is_file());
    assert!(!repo.join(".git/refs/heads/main").exists());
    assert!(!repo.join(".git/refs/tags/packed").exists());
    assert!(repo.join(".git/refs/heads/topic/loose").is_file());
    assert!(repo.join(".git/refs/tags/loose").is_file());

    if mode == "--show-ref-same-name" {
        git(&["update-ref", "refs/tags/shared", &loose]);
        let head = format!("{packed} refs/heads/shared\n");
        let tag = format!("{loose} refs/tags/shared\n");
        let both = format!("{head}{tag}");
        let head_id = format!("{packed}\n");
        let tag_id = format!("{loose}\n");
        let before = ref_inventory_snapshot(&repo);
        for (args, expected) in [
            (&["show-ref", "--heads", "shared"][..], head.as_bytes()),
            (&["show-ref", "--tags", "shared"][..], tag.as_bytes()),
            (&["show-ref", "shared"][..], both.as_bytes()),
            (&["show-ref", "--verify", "refs/heads/shared", "refs/tags/shared"][..], both.as_bytes()),
            (&["rev-parse", "--verify", "--quiet", "refs/heads/shared"][..], head_id.as_bytes()),
            (&["rev-parse", "--verify", "--quiet", "refs/tags/shared"][..], tag_id.as_bytes()),
        ] {
            for exe in [stock, native] {
                let out = run(exe, &repo, &repo, args);
                assert_eq!(out.status.code(), Some(0), "{format}: {exe:?} {args:?}: {out:?}");
                assert_eq!(out.stdout, expected, "{format}: {exe:?} {args:?}");
                assert!(out.stderr.is_empty(), "{format}: {exe:?} {args:?}: {out:?}");
                assert_eq!(ref_inventory_snapshot(&repo), before);
            }
        }
        println!("{format}: six same-name branch and tag comparisons; metadata unchanged");
        return;
    }

    if mode == "--show-ref-quiet-multi" {
        let before = ref_inventory_snapshot(&repo);
        for (args, code) in [
            (&["show-ref", "--verify", "--quiet", "refs/tags/packed", "refs/heads/topic/loose"][..], 0),
            (&["show-ref", "--verify", "-q", "--", "refs/heads/topic/loose", "refs/tags/packed"][..], 0),
            (&["show-ref", "--verify", "--quiet", "refs/tags/packed", "refs/heads/absent"][..], 1),
            (&["show-ref", "--verify", "-q", "--", "refs/tags/absent", "refs/heads/topic/loose"][..], 1),
        ] {
            for exe in [stock, native] {
                let out = run(exe, &repo, &repo, args);
                assert_eq!(out.status.code(), Some(code), "{format}: {exe:?} {args:?}: {out:?}");
                assert!(out.stdout.is_empty() && out.stderr.is_empty(), "{format}: {exe:?} {args:?}: {out:?}");
                assert_eq!(ref_inventory_snapshot(&repo), before);
            }
        }
        println!("{format}: four multi-ref quiet verification comparisons; metadata unchanged");
        return;
    }

    if mode == "--show-ref-missing-middle" {
        let packed_row = format!("{packed} refs/tags/packed\n");
        let loose_row = format!("{loose} refs/heads/topic/loose\n");
        let before = ref_inventory_snapshot(&repo);
        for (first, last, prefix) in [
            ("refs/tags/packed", "refs/heads/topic/loose", packed_row.as_bytes()),
            ("refs/heads/topic/loose", "refs/tags/packed", loose_row.as_bytes()),
        ] {
            let args = ["show-ref", "--verify", first, "refs/heads/absent", last];
            for exe in [stock, native] {
                let out = run(exe, &repo, &repo, &args);
                assert_eq!(out.status.code(), Some(128), "{format}: {exe:?} {args:?}: {out:?}");
                assert_eq!(out.stdout, prefix, "{format}: {exe:?} {args:?}");
                assert_eq!(out.stderr, b"fatal: 'refs/heads/absent' - not a valid ref\n", "{format}: {exe:?} {args:?}");
                assert_eq!(ref_inventory_snapshot(&repo), before);
            }
        }
        println!("{format}: two non-quiet missing-middle comparisons; metadata unchanged");
        return;
    }

    let branches = format!("{packed} refs/heads/main\n{loose} refs/heads/topic/loose\n");
    let tags = format!("{loose} refs/tags/loose\n{packed} refs/tags/packed\n");
    let before = ref_inventory_snapshot(&repo);
    for (name, args, code, stdout, stderr) in [
        ("heads", &["show-ref", "--heads"][..], 0, branches.as_bytes(), b"".as_slice()),
        ("tags", &["show-ref", "--tags"][..], 0, tags.as_bytes(), b"".as_slice()),
        ("quiet-packed", &["show-ref", "--quiet", "--heads", "main"][..], 0, b"".as_slice(), b"".as_slice()),
        ("quiet-loose", &["show-ref", "-q", "--tags", "--", "loose"][..], 0, b"".as_slice(), b"".as_slice()),
        ("quiet-filtered", &["show-ref", "--quiet", "--heads", "packed"][..], 1, b"".as_slice(), b"".as_slice()),
        ("quiet-no-match", &["show-ref", "-q", "absent"][..], 1, b"".as_slice(), b"".as_slice()),
        ("exists-packed", &["show-ref", "--exists", "refs/tags/packed"][..], 0, b"".as_slice(), b"".as_slice()),
        ("exists-absent", &["show-ref", "--exists", "refs/heads/absent"][..], 2, b"".as_slice(),
            b"error: reference does not exist\n".as_slice()),
    ] {
        for (tool, exe) in [("stock", stock), ("mrml", native)] {
            let out = run(exe, &repo, &repo, args);
            fs::write(root.join(format!("{format}-{name}.{tool}.stdout")), &out.stdout).unwrap();
            fs::write(root.join(format!("{format}-{name}.{tool}.stderr")), &out.stderr).unwrap();
            fs::write(root.join(format!("{format}-{name}.{tool}.exit")), format!("{:?}\n", out.status.code())).unwrap();
            assert_eq!(out.status.code(), Some(code), "{format}: {tool} {args:?} {out:?}");
            assert_eq!(out.stdout, stdout, "{format}: {tool} {args:?}");
            assert_eq!(out.stderr, stderr, "{format}: {tool} {args:?}");
            assert_eq!(ref_inventory_snapshot(&repo), before);
        }
    }
    println!("{format}: eight stock matches for quiet listing, namespace filters and exact existence; fixture unchanged");
}

fn ref_inventory_type_fixture(
    stock: &Path, native: &Path, scope: &Path, format: &str, mode: &str,
) {
    let repo = scope.join(format);
    fs::create_dir(&repo).unwrap();
    let git = |args: &[&str]| {
        let result = command(stock, scope, scope, &["-C", repo.to_str().unwrap()])
            .args(args)
            .env("GIT_AUTHOR_NAME", "Fixture").env("GIT_AUTHOR_EMAIL", "fixture@example.invalid")
            .env("GIT_COMMITTER_NAME", "Fixture").env("GIT_COMMITTER_EMAIL", "fixture@example.invalid")
            .stdin(std::process::Stdio::null()).output().unwrap();
        String::from_utf8(checked(result)).unwrap().trim_end().to_owned()
    };
    git(&["init", "-qb", "main", &format!("--object-format={format}")]);
    let tree = git(&["write-tree"]);
    let tip = git(&["commit-tree", &tree, "-m", "Fixture"]);
    git(&["update-ref", "refs/heads/main", &tip]);
    git(&["tag", "-a", "-m", "Fixture tag", "annotated", &tip]);
    let tag = git(&["rev-parse", "refs/tags/annotated"]);
    if mode == "--ref-inventory-tag-prefix" {
        git(&["tag", "train/v1", &tip]);
    }
    git(&["pack-refs", "--all", "--prune"]);
    git(&["tag", "lightweight", &tip]);
    if mode == "--ref-inventory-tag-prefix" {
        git(&["tag", "train/v2", &tip]);
        git(&["tag", "training/v3", &tip]);
    }

    if mode == "--show-ref-nested-tag" {
        git(&["tag", "-a", "-m", "Outer tag", "outer", &tag]);
        let outer = git(&["rev-parse", "refs/tags/outer"]);
        let rows = format!(
            "{tag} refs/tags/annotated\n{tip} refs/tags/annotated^{{}}\n\
             {tip} refs/tags/lightweight\n{outer} refs/tags/outer\n{tip} refs/tags/outer^{{}}\n"
        );
        let selected = format!("{outer} refs/tags/outer\n{tip} refs/tags/outer^{{}}\n{tip} refs/tags/lightweight\n");
        let before = ref_inventory_snapshot(&repo);
        for (args, expected_code, expected) in [
            (&["show-ref", "--tags", "--dereference"][..], 0, rows.as_bytes()),
            (&["show-ref", "--verify", "-d", "refs/tags/outer", "refs/tags/lightweight"][..],
                0, selected.as_bytes()),
            (&["show-ref", "--tags", "--dereference", "absent"][..], 1, b"".as_slice()),
        ] {
            for exe in [stock, native] {
                let out = run(exe, &repo, scope, args);
                assert_eq!(out.status.code(), Some(expected_code), "{format}: {exe:?}: {out:?}");
                assert_eq!(out.stdout, expected, "{format}: {exe:?}: {args:?}: {out:?}");
                assert!(out.stderr.is_empty(), "{format}: {exe:?}: {out:?}");
                assert_eq!(ref_inventory_snapshot(&repo), before);
            }
        }
        println!("{format}: three nested tag dereference comparisons; metadata unchanged");
        return;
    }

    let typed = "--format=%(refname) %(objectname) %(objecttype)";
    let branch = format!("refs/heads/main {tip} commit\n");
    let all = format!("{branch}refs/tags/annotated {tag} tag\nrefs/tags/lightweight {tip} commit\n");
    let before = ref_inventory_snapshot(&repo);
    let invoke = |exe: &Path, args: &[&str]| {
        let out = command(exe, scope, scope, &["-C", repo.to_str().unwrap(), "for-each-ref"])
            .args(args).output().unwrap();
        assert_eq!(ref_inventory_snapshot(&repo), before);
        out
    };
    if mode == "--ref-inventory-tag-prefix" {
        const NAMES: &str = "--format=%(refname)";
        let train = b"refs/tags/train/v1\nrefs/tags/train/v2\n";
        for (args, expected) in [
            (&[NAMES, "refs/tags/train"][..], train.as_slice()),
            (&[NAMES, "refs/tags/train/"][..], train.as_slice()),
            (&[NAMES, "refs/tags/train/v2", "refs/tags/train"][..], train.as_slice()),
            (&[NAMES, "refs/tags/training"][..], b"refs/tags/training/v3\n".as_slice()),
        ] {
            for exe in [stock, native] {
                let out = invoke(exe, args);
                assert_eq!(out.status.code(), Some(0), "{format}: {exe:?}: {args:?}: {out:?}");
                assert_eq!(out.stdout, expected, "{format}: {exe:?}: {args:?}");
                assert!(out.stderr.is_empty(), "{out:?}");
            }
        }
        println!("{format}: four nested tag-prefix comparisons; metadata unchanged");
        return;
    }
    if mode == "--ref-inventory-tag-formats" {
        let direct = format!("refs/tags/annotated {tag}\nrefs/tags/lightweight {tip}\n");
        let typed_tags = format!("refs/tags/annotated {tag} tag\nrefs/tags/lightweight {tip} commit\n");
        for (projection, expected) in [
            ("--format=%(refname)", b"refs/tags/annotated\nrefs/tags/lightweight\n".as_slice()),
            ("--format=%(refname) %(objectname)", direct.as_bytes()),
            (typed, typed_tags.as_bytes()),
        ] {
            for exe in [stock, native] {
                let out = invoke(exe, &[projection, "refs/tags/"]);
                assert_eq!(out.status.code(), Some(0), "{format}: {exe:?}: {out:?}");
                assert_eq!(out.stdout, expected, "{format}: {exe:?}: {projection}");
                assert!(out.stderr.is_empty(), "{out:?}");
            }
        }
        let nul = &["--format=%(refname)%00", "refs/tags/"];
        let stock_out = invoke(stock, nul);
        assert_eq!(stock_out.status.code(), Some(0));
        assert_eq!(stock_out.stdout, b"refs/tags/annotated\0\nrefs/tags/lightweight\0\n");
        assert!(stock_out.stderr.is_empty());
        let native_out = invoke(native, nul);
        assert_eq!(native_out.status.code(), Some(1), "{native_out:?}");
        assert!(native_out.stdout.is_empty(), "{native_out:?}");
        println!("{format}: three tag format comparisons and one unsupported NUL-format refusal; metadata unchanged");
        return;
    }
    for (args, expected) in [
        (&[typed, "refs/tags/", "refs/heads/"][..], all.as_bytes()),
        (&[typed, "--count", "1", "refs/tags/", "refs/heads/"][..], branch.as_bytes()),
        (&[typed, "refs/tags/absent"][..], b"".as_slice()),
    ] {
        for exe in [stock, native] {
            let out = invoke(exe, args);
            assert_eq!(out.status.code(), Some(0), "{format}: {exe:?} {args:?}: {out:?}");
            assert_eq!(out.stdout, expected);
            assert!(out.stderr.is_empty());
        }
    }
    for args in [
        &[typed, "refs/heads/", "refs/tags/*"][..],
        &["--format=%(refname) %(objectname) %(*objecttype)", "refs/tags/"][..],
    ] {
        let out = invoke(native, args);
        assert_eq!(out.status.code(), Some(1), "{format}: {args:?}: {out:?}");
        assert!(out.stdout.is_empty());
    }
    println!("{format}: three direct-object inventory comparisons and two empty-output refusals");
}

fn ref_inventory_count_fixture(stock: &Path, native: &Path, scope: &Path, format: &str, split: bool) {
    let repo = scope.join(format);
    fs::create_dir(&repo).unwrap();
    let git = |args: &[&str]| {
        let result = command(stock, scope, scope, &["-C", repo.to_str().unwrap()])
            .args(args)
            .env("GIT_AUTHOR_NAME", "Fixture").env("GIT_AUTHOR_EMAIL", "fixture@example.invalid")
            .env("GIT_COMMITTER_NAME", "Fixture").env("GIT_COMMITTER_EMAIL", "fixture@example.invalid")
            .stdin(std::process::Stdio::null())
            .output().unwrap();
        String::from_utf8(checked(result)).unwrap().trim_end().to_owned()
    };
    git(&["init", "-qb", "main", &format!("--object-format={format}")]);
    let tree = git(&["write-tree"]);
    let tip = git(&["commit-tree", &tree, "-m", "Fixture"]);
    for name in ["refs/heads/topic/z", "refs/heads/topic/aa", "refs/tags/outside"] {
        git(&["update-ref", name, &tip]);
    }
    git(&["pack-refs", "--all", "--prune"]);
    git(&["update-ref", "refs/heads/topic/b", &tip]);

    let before = ref_inventory_snapshot(&repo);
    let full = "--format=%(refname) %(objectname)";
    let names = "--format=%(refname)";
    let prefix = "refs/heads/topic";
    let first = format!("refs/heads/topic/aa {tip}\n");
    let invoke = |exe: &Path, args: &[&str]| {
        let out = command(exe, scope, scope, &["-C", repo.to_str().unwrap(), "for-each-ref"])
            .args(args).output().unwrap();
        assert_eq!(ref_inventory_snapshot(&repo), before);
        out
    };
    if split {
        let mixed = format!("refs/heads/topic/aa {tip}\nrefs/heads/topic/b {tip}\nrefs/heads/topic/z {tip}\nrefs/tags/outside {tip}\n");
        for (args, expected) in [
            (&[full, "--count", "4", "refs/tags/", "refs/heads/"][..], mixed.as_bytes()),
            (&[names, "--count", "2", "refs/tags/", prefix, "refs/heads/topic/aa"][..], b"refs/heads/topic/aa\nrefs/heads/topic/b\n".as_slice()),
            (&[names, "--count", "0", "refs/tags/"][..], b"refs/tags/outside\n".as_slice()),
            (&[full, "--count", "1", "refs/heads/absent"][..], b"".as_slice()),
        ] {
            for exe in [stock, native] {
                let out = invoke(exe, args);
                assert_eq!(out.status.code(), Some(0), "{format}: {exe:?} {args:?}: {out:?}");
                assert_eq!(out.stdout, expected, "{format}: {exe:?} {args:?}");
                assert!(out.stderr.is_empty(), "{format}: {exe:?} {args:?}: {out:?}");
            }
        }
        for args in [
            &["--count", "1", names, prefix][..],
            &[names, prefix, "--count", "1"][..],
        ] {
            let oracle = invoke(stock, args);
            assert_eq!(oracle.status.code(), Some(0), "{format}: {args:?}: {oracle:?}");
            assert_eq!(oracle.stdout, b"refs/heads/topic/aa\n");
            assert!(oracle.stderr.is_empty());
            let actual = invoke(native, args);
            assert_eq!(actual.status.code(), Some(1), "{format}: {args:?}: {actual:?}");
            assert!(actual.stdout.is_empty());
        }
        for args in [
            &[names, "--count"][..],
            &[names, "--count", "-1", prefix][..],
            &[names, "--count", "1", "--count=2", prefix][..],
        ] {
            let out = invoke(native, args);
            assert_eq!(out.status.code(), Some(1), "{format}: {args:?}: {out:?}");
            assert!(out.stdout.is_empty());
        }
        println!("{format}: four split-count matches and five empty-output refusals, including two stock option-order differences");
        return;
    }
    for (args, expected) in [
        (&[full, "--count=1", prefix][..], first.as_bytes()),
        (&[names, "--count=2", prefix, "refs/heads/topic/aa"][..], b"refs/heads/topic/aa\nrefs/heads/topic/b\n".as_slice()),
        (&[names, "--count=0", prefix][..], b"refs/heads/topic/aa\nrefs/heads/topic/b\nrefs/heads/topic/z\n".as_slice()),
        (&[names, "--count=2", "refs/heads/absent"][..], b"".as_slice()),
    ] {
        for exe in [stock, native] {
            let out = invoke(exe, args);
            assert_eq!(out.status.code(), Some(0), "{format}: {exe:?} {args:?}: {out:?}");
            assert_eq!(out.stdout, expected, "{format}: {exe:?} {args:?}");
            assert!(out.stderr.is_empty(), "{format}: {exe:?} {args:?}: {out:?}");
        }
    }
    for args in [
        &[full, "--count=-1", prefix][..],
        &[full, "--count=", prefix][..],
        &[full, "--count=999999999999999999999999", prefix][..],
        &[full, "--count=1", "--count=2", prefix][..],
    ] {
        let out = invoke(native, args);
        assert_eq!(out.status.code(), Some(1), "{format}: {args:?} {out:?}");
        assert!(out.stdout.is_empty());
    }
    println!("{format}: four sorted ref count comparisons and four empty-output refusals; fixture unchanged");
}

fn ref_inventory_fixture(stock: &Path, native: &Path, root: &Path, format: &str) {
    let scope = root.join(format);
    let repo = scope.join("repo");
    let linked = scope.join("linked fixture");
    fs::create_dir_all(&repo).unwrap();
    const FORMAT: &str = "--format=%(refname) %(objectname)";
    let invoke = |exe: &Path, cwd: &Path, args: &[&str]| {
        command(exe, cwd, &scope, args)
            .env("GIT_CONFIG_GLOBAL", if cfg!(windows) { "NUL" } else { "/dev/null" })
            .env("GIT_AUTHOR_NAME", "Disposable Fixture")
            .env("GIT_AUTHOR_EMAIL", "fixture@example.invalid")
            .env("GIT_COMMITTER_NAME", "Disposable Fixture")
            .env("GIT_COMMITTER_EMAIL", "fixture@example.invalid")
            .output().unwrap()
    };
    let git = |args: &[&str]| checked(invoke(stock, &repo, args));
    let compare = |cwd: &Path, args: &[&str]| {
        let before = ref_inventory_snapshot(&scope);
        let expected = checked(invoke(stock, cwd, args));
        let actual = checked(invoke(native, cwd, args));
        assert_eq!(actual, expected, "{format}: {args:?}");
        assert_eq!(ref_inventory_snapshot(&scope), before, "{format}: changed during {args:?}");
        actual
    };
    let refuse = |args: &[&str]| {
        let before = ref_inventory_snapshot(&scope);
        let actual = invoke(native, &repo, args);
        assert!(!actual.status.success() && actual.stdout.is_empty(), "{format}: {args:?}: {actual:?}");
        assert_eq!(ref_inventory_snapshot(&scope), before, "{format}: changed during refusal");
    };

    git(&["init", "-q", "-b", "main", &format!("--object-format={format}")]);
    let compare_quiet = |cwd: &Path, args: &[&str], code: i32, stdout: &[u8]| {
        let before = ref_inventory_snapshot(&scope);
        for exe in [stock, native] {
            let result = invoke(exe, cwd, args);
            assert_eq!(result.status.code(), Some(code), "{format}: {exe:?}: {args:?}: {result:?}");
            assert_eq!(result.stdout, stdout, "{format}: {exe:?}: {args:?}");
            assert!(result.stderr.is_empty(), "{format}: {exe:?}: {args:?}: {result:?}");
            assert_eq!(ref_inventory_snapshot(&scope), before, "{format}: changed during {args:?}");
        }
    };
    let empty = compare(&repo, &["for-each-ref", FORMAT]);
    ref_inventory_record::assert_matches(std::iter::empty::<(&str, &str)>(), &empty);
    compare_quiet(&repo, &["show-ref", "--verify", "--quiet", "refs/heads/main"], 1, b"");
    compare_quiet(&repo, &["rev-parse", "--verify", "--quiet", "refs/heads/main"], 1, b"");
    fs::write(repo.join("tracked"), b"fixture\n").unwrap();
    git(&["add", "--", "tracked"]);
    git(&["commit", "-qm", "Initial"]);
    let first = String::from_utf8(git(&["rev-parse", "HEAD"])).unwrap();
    git(&["branch", "topic/one"]);
    git(&["branch", "topic-extra"]);
    git(&["tag", "-a", "-m", "Annotated fixture", "release"]);
    git(&["update-ref", "refs/remotes/fixture/main", "HEAD"]);
    git(&["symbolic-ref", "refs/remotes/fixture/HEAD", "refs/remotes/fixture/main"]);
    let caller = ["for-each-ref", FORMAT, "refs/heads/", "refs/tags/"];
    let tag = String::from_utf8(git(&["rev-parse", "refs/tags/release"])).unwrap();
    compare_quiet(&repo, &["show-ref", "--verify", "--quiet", "refs/heads/main"], 0, b"");
    compare_quiet(&repo, &["rev-parse", "--verify", "--quiet", "refs/heads/main"], 0, first.as_bytes());
    compare_quiet(&repo, &["rev-parse", "--verify", "-q", "refs/heads/absent"], 1, b"");
    let advertised = [
        ("refs/heads/main", first.trim_end()),
        ("refs/heads/topic-extra", first.trim_end()),
        ("refs/heads/topic/one", first.trim_end()),
        ("refs/tags/release", tag.trim_end()),
    ];
    let transcript = compare(&repo, &caller);
    ref_inventory_record::assert_matches(advertised, &transcript);
    let nested = compare(&repo, &["for-each-ref", FORMAT, "refs/heads/topic", "refs/heads/topic/one"]);
    ref_inventory_record::assert_matches([advertised[2]], &nested);
    for prefix in ["refs/heads/topic-extra/", "refs/heads/absent"] {
        let empty = compare(&repo, &["for-each-ref", FORMAT, prefix]);
        ref_inventory_record::assert_matches(std::iter::empty::<(&str, &str)>(), &empty);
    }
    compare(&repo, &["for-each-ref", FORMAT]);

    git(&["pack-refs", "--all", "--prune"]);
    let packed_transcript = compare(&repo, &caller);
    ref_inventory_record::assert_matches(advertised, &packed_transcript);
    compare_quiet(&repo, &["show-ref", "--verify", "--quiet", "refs/tags/release"], 0, b"");
    compare_quiet(&repo, &["rev-parse", "--verify", "-q", "refs/tags/release"], 0, tag.as_bytes());
    git(&["commit", "--allow-empty", "-qm", "Loose update over packed main"]);
    git(&["worktree", "add", "-q", "--detach", linked.to_str().unwrap()]);
    let common_args = ["rev-parse", "--path-format=absolute", "--git-common-dir"];
    assert_eq!(compare(&linked, &common_args), checked(invoke(stock, &repo, &common_args)));
    let linked_transcript = compare(&linked, &caller);
    let main = String::from_utf8(git(&["rev-parse", "HEAD"])).unwrap();
    let mut linked_advertised = advertised;
    linked_advertised[0].1 = main.trim_end();
    ref_inventory_record::assert_matches(linked_advertised, &linked_transcript);
    compare(&linked, &["for-each-ref", FORMAT]);
    compare(&linked, &["show-ref", "--head", "--dereference"]);
    compare_quiet(&linked, &["rev-parse", "--verify", "--quiet", "refs/heads/main"], 0, main.as_bytes());
    compare_quiet(&linked, &["show-ref", "--verify", "--quiet", "refs/heads/absent"], 1, b"");
    for reference in ["main", "refs/remotes/fixture/main"] {
        let before = ref_inventory_snapshot(&scope);
        let args = ["rev-parse", "--verify", "--quiet", reference];
        let actual = invoke(native, &repo, &args);
        assert_eq!(actual.status.code(), Some(128), "{format}: {args:?}: {actual:?}");
        assert!(actual.stdout.is_empty() && !actual.stderr.is_empty(), "{format}: {args:?}: {actual:?}");
        assert_eq!(ref_inventory_snapshot(&scope), before);
    }

    for args in [
        &["for-each-ref"][..],
        &["for-each-ref", "--format=%(objectname) %(refname)"][..],
        &["for-each-ref", FORMAT, "--sort=-refname"][..],
        &["for-each-ref", FORMAT, "refs/heads/*"][..],
    ] {
        refuse(args);
    }
    let too_many = ["for-each-ref", FORMAT].into_iter()
        .chain(std::iter::repeat_n("refs/heads/", 65)).collect::<Vec<_>>();
    refuse(&too_many);
    fs::write(repo.join(".git/refs/heads/dangling"), format!("{}\n", "1".repeat(first.trim_end().len()))).unwrap();
    refuse(&caller);

    println!("{format}: 20 ref inventory, recovery and exact-ref comparisons; 8 empty-output refusals; metadata unchanged");
}

fn ref_names_fixture(stock: &Path, native: &Path, root: &Path, format: &str) {
    const FORMAT: &str = "--format=%(refname)";
    let scope = root.join(format);
    fs::create_dir(&scope).unwrap();
    let git = |args: &[&str]| {
        checked(command(stock, &scope, &scope, args)
            .env("GIT_AUTHOR_NAME", "Fixture")
            .env("GIT_AUTHOR_EMAIL", "fixture@example.invalid")
            .env("GIT_COMMITTER_NAME", "Fixture")
            .env("GIT_COMMITTER_EMAIL", "fixture@example.invalid")
            .output().unwrap())
    };
    let compare = |args: &[&str], expected: &[u8]| {
        let before = ref_inventory_snapshot(&scope);
        for exe in [stock, native] {
            let observed = run(exe, &scope, &scope, args);
            assert_eq!(observed.status.code(), Some(0), "{format}: {exe:?}: {args:?}: {observed:?}");
            assert_eq!(observed.stdout, expected, "{format}: {exe:?}: {args:?}");
            assert!(observed.stderr.is_empty(), "{format}: {exe:?}: {args:?}: {observed:?}");
            assert_eq!(ref_inventory_snapshot(&scope), before);
        }
    };
    git(&["init", "-q", "-b", "main", &format!("--object-format={format}")]);
    compare(&["for-each-ref", FORMAT], b"");
    git(&["commit", "--allow-empty", "-qm", "Fixture"]);
    git(&["branch", "topic/one"]);
    git(&["branch", "topic-extra"]);
    git(&["tag", "-a", "-m", "Fixture tag", "release"]);
    compare(&["for-each-ref", FORMAT],
        b"refs/heads/main\nrefs/heads/topic-extra\nrefs/heads/topic/one\nrefs/tags/release\n");
    compare(&["for-each-ref", FORMAT, "refs/heads/topic", "refs/heads/topic/one"],
        b"refs/heads/topic/one\n");
    compare(&["for-each-ref", FORMAT, "refs/tags/missing"], b"");
    git(&["pack-refs", "--all", "--prune"]);
    compare(&["for-each-ref", FORMAT, "refs/tags/"], b"refs/tags/release\n");

    let before = ref_inventory_snapshot(&scope);
    let invalid = run(native, &scope, &scope,
        &["for-each-ref", FORMAT, "refs/heads/main", "--sort=-refname"]);
    assert!(!invalid.status.success() && invalid.stdout.is_empty() && !invalid.stderr.is_empty(), "{invalid:?}");
    assert_eq!(ref_inventory_snapshot(&scope), before);
    println!("{format}: 5 names-only stock comparisons; 1 empty-output refusal; metadata unchanged");
}

fn primary_relative_toplevel_relative_c_fixture(stock: &Path, native: &Path, root: &Path) {
    let repo = root.join("sha1");
    fs::create_dir_all(repo.join("nested space/child")).unwrap();
    checked(run(stock, &repo, root, &["init", "-q", "--template=", "--object-format=sha1"]));

    let before = ref_inventory_snapshot(&repo);
    let args = [
        "-C", "./nested space/child/", "rev-parse", "--path-format=relative", "--show-toplevel",
    ];
    for exe in [stock, native] {
        let result = run(exe, &repo, root, &args);
        assert_eq!(result.status.code(), Some(0), "{args:?}: {result:?}");
        assert_eq!(result.stdout, b"../../\n", "{args:?}: {result:?}");
        assert!(result.stderr.is_empty(), "{args:?}: {result:?}");
    }
    assert_eq!(ref_inventory_snapshot(&repo), before);
    println!("sha1: nested relative -C relative top-level stock comparison; metadata unchanged");
}

fn primary_common_dir_relative_c_fixture(stock: &Path, native: &Path, root: &Path) {
    for format in ["sha1", "sha256"] {
        let repo = root.join(format);
        fs::create_dir_all(repo.join("nested space/child")).unwrap();
        let object_format = format!("--object-format={format}");
        checked(run(stock, &repo, root, &["init", "-q", "--template=", &object_format]));

        let before = ref_inventory_snapshot(&repo);
        let args = ["-C", "./nested space/child/", "rev-parse", "--git-common-dir"];
        for exe in [stock, native] {
            let result = run(exe, &repo, root, &args);
            assert_eq!(result.status.code(), Some(0), "{format}: {exe:?}: {result:?}");
            assert_eq!(result.stdout, b"../../.git\n", "{format}: {exe:?}: {result:?}");
            assert!(result.stderr.is_empty(), "{format}: {exe:?}: {result:?}");
        }
        assert_eq!(ref_inventory_snapshot(&repo), before);
        println!("{format}: nested relative -C common-directory stock comparison; metadata unchanged");
    }
}

fn git_common_dir_fixture(stock: &Path, native: &Path, root: &Path, format: &str) {
    let scope = root.join(format);
    let primary = scope.join("main checkout");
    let linked = scope.join("linked checkout");
    let bare = scope.join("bare");
    let outside = scope.join("outside");
    for dir in [&primary, &bare, &outside] {
        fs::create_dir_all(dir).unwrap();
    }
    let object_format = format!("--object-format={format}");
    let git = |cwd: &Path, args: &[&str]| {
        checked(command(stock, cwd, &scope, args)
            .env("GIT_AUTHOR_NAME", "Fixture")
            .env("GIT_AUTHOR_EMAIL", "fixture@example.invalid")
            .env("GIT_COMMITTER_NAME", "Fixture")
            .env("GIT_COMMITTER_EMAIL", "fixture@example.invalid")
            .output().unwrap())
    };
    git(&primary, &["init", "-q", "-b", "main", &object_format]);
    git(&primary, &["commit", "--allow-empty", "-qm", "Fixture"]);
    git(&primary, &["worktree", "add", "-q", "--detach", linked.to_str().unwrap()]);
    git(&bare, &["init", "--bare", "-q", &object_format]);
    let bare_nested = bare.join("nested");
    fs::create_dir(&bare_nested).unwrap();
    // Keep an unsupported fixture from discovering a checkout above the test root.
    fs::write(outside.join(".git"), b"unsupported fixture layout\n").unwrap();
    let nested = [&primary, &linked].map(|checkout| {
        let directory = checkout.join("nested");
        fs::create_dir(&directory).unwrap();
        directory
    });
    let admin_bytes = git(&linked, &["rev-parse", "--absolute-git-dir"]);
    let admin = Path::new(std::str::from_utf8(&admin_bytes).unwrap().trim_end());
    let protected = [
        primary.join(".git/config"), primary.join(".git/HEAD"),
        admin.join("HEAD"), admin.join("index"), admin.join("commondir"), linked.join(".git"), bare.join("HEAD"), bare.join("config"), outside.join(".git"),
    ];
    let snapshot = || protected.each_ref().map(|path| fs::read(path).unwrap());
    let before = snapshot();
    let args = ["rev-parse", "--path-format=absolute", "--git-common-dir"];
    let primary_common = git(&primary, &args);
    assert_ne!(primary_common, admin_bytes);
    for cwd in [&primary, &linked, &nested[0], &nested[1]] {
        let expected = git(cwd, &args);
        assert_eq!(expected, primary_common);
        assert_eq!(checked(command(native, cwd, &scope, &args).output().unwrap()), expected);
    }
    // The location profile also admits explicitly relative common-directory paths.
    let relative = ["rev-parse", "--path-format=relative", "--git-common-dir"];
    let expected = run(stock, &linked, &scope, &relative);
    let actual = run(native, &linked, &scope, &relative);
    assert_eq!(expected.status.code(), Some(0), "{format}: {expected:?}");
    assert_eq!(actual.status.code(), expected.status.code(), "{format}: {actual:?}");
    assert_eq!(expected.stdout, b"../main checkout/.git\n");
    assert_eq!(actual.stdout, expected.stdout);
    assert!(actual.stderr.is_empty() && expected.stderr.is_empty());

    for (cwd, args) in [
        (&bare, args.as_slice()),
        (&bare_nested, args.as_slice()),
        (&outside, args.as_slice()),
    ] {
        let result = command(native, cwd, &scope, args).output().unwrap();
        assert!(!result.status.success() && result.stdout.is_empty(), "{result:?}");
    }
    let overridden = command(native, &linked, &scope, &args)
        .env("GIT_COMMON_DIR", primary.join(".git")).output().unwrap();
    assert!(!overridden.status.success() && overridden.stdout.is_empty(), "{overridden:?}");
    assert_eq!(snapshot(), before);
    println!("{format}: 5 explicit common-directory byte comparisons; 4 refusals; metadata unchanged");
}

fn ls_files_index_fixture(stock: &Path, native: &Path, root: &Path, format: &str) {
    use std::{io::Write, process::Stdio};

    let scope = root.join(format);
    let primary = scope.join("primary");
    let linked = scope.join("linked");
    let unborn = scope.join("unborn");
    let bare = scope.join("bare");
    for cwd in [&primary, &unborn, &bare] {
        fs::create_dir_all(cwd).unwrap();
    }
    let git = |cwd: &Path, args: &[&str]| {
        checked(command(stock, cwd, &scope, args)
            .env("GIT_AUTHOR_NAME", "Fixture")
            .env("GIT_AUTHOR_EMAIL", "fixture@example.invalid")
            .env("GIT_COMMITTER_NAME", "Fixture")
            .env("GIT_COMMITTER_EMAIL", "fixture@example.invalid")
            .output().unwrap())
    };
    let object_format = format!("--object-format={format}");
    git(&primary, &["init", "-q", "-b", "main", &object_format]);
    git(&unborn, &["init", "-q", &object_format]);
    git(&bare, &["init", "-q", "--bare", &object_format]);
    let files = ["ascii.txt", "space name.txt", "nested/caf├⌐.txt"];
    fs::create_dir(primary.join("nested")).unwrap();
    for path in files {
        fs::write(primary.join(path), path.as_bytes()).unwrap();
    }
    git(&primary, &["add", "--", "."]);
    git(&primary, &["update-index", "--chmod=+x", "--", files[1]]);
    git(&primary, &["commit", "-qm", "Fixture"]);
    git(&primary, &["worktree", "add", "-q", "--detach", linked.to_str().unwrap()]);
    fs::write(linked.join("linked only.txt"), b"linked index only").unwrap();
    git(&linked, &["add", "--", "linked only.txt"]);
    let admin_bytes = git(&linked, &["rev-parse", "--absolute-git-dir"]);
    let admin = Path::new(std::str::from_utf8(&admin_bytes).unwrap().trim_end());

    let forms: &[&[&str]] = &[
        &[], &["--cached"], &["-c", "-z"], &["-z"], &["--stage"],
        &["-s", "-z"], &["--cached", "--stage", "-z"],
    ];
    let compare = |cwd: &Path, flags: &[&str]| {
        let args = [&["ls-files"][..], flags].concat();
        let oracle = run(stock, cwd, &scope, &args);
        let actual = run(native, cwd, &scope, &args);
        assert_eq!(oracle.status.code(), Some(0), "{format}: {cwd:?}: {args:?}: {oracle:?}");
        assert_eq!(actual.status.code(), oracle.status.code(), "{format}: {cwd:?}: {args:?}: {actual:?}");
        assert_eq!(actual.stdout, oracle.stdout, "{format}: {cwd:?}: {args:?}");
        assert!(oracle.stderr.is_empty() && actual.stderr.is_empty(), "{oracle:?} {actual:?}");
        actual.stdout
    };
    let refuses = |cwd: &Path, args: &[&str]| {
        let actual = run(native, cwd, &scope, args);
        assert!(!actual.status.success() && actual.stdout.is_empty(), "{format}: {cwd:?}: {args:?}: {actual:?}");
    };
    let before = ref_inventory_snapshot(&scope);
    for cwd in [&primary, &linked] {
        for flags in forms {
            compare(cwd, flags);
        }
    }
    assert!(compare(&unborn, &["--stage"]).is_empty());
    assert!(compare(&unborn, &["--cached", "-z"]).is_empty());
    compare(&primary, &["-z", "--", "*.txt"]);
    for path in files {
        let row = compare(&primary, &["--stage", "-z", "--", path]);
        assert_eq!(row.iter().filter(|&&byte| byte == 0).count(), 1);
        assert!(row.ends_with(format!(" 0\t{path}\0").as_bytes()));
    }
    assert!(compare(&primary, &["--stage", "-z", "--", "absent.txt"]).is_empty());
    assert!(compare(&unborn, &["--stage", "-z", "--", files[0]]).is_empty());
    assert_eq!(ref_inventory_snapshot(&scope), before);

    for cwd in [&primary, &linked] {
        let mut record = String::new();
        for (stage, path) in (1..=3).zip(files) {
            let revision = format!(":{path}");
            let id = git(cwd, &["rev-parse", &revision]);
            let id = std::str::from_utf8(&id).unwrap().trim_end();
            record.push_str(&format!("100644 {id} {stage}\tconflict space.txt\n"));
        }
        let mut update = command(stock, cwd, &scope, &["update-index", "--index-info"])
            .stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped())
            .spawn().unwrap();
        update.stdin.take().unwrap().write_all(record.as_bytes()).unwrap();
        checked(update.wait_with_output().unwrap());
    }
    let before = ref_inventory_snapshot(&scope);
    for cwd in [&primary, &linked] {
        for flags in forms {
            let output = compare(cwd, flags);
            if *flags == ["--stage"] {
                let text = std::str::from_utf8(&output).unwrap();
                for stage in 1..=3 {
                    assert!(text.contains(&format!(" {stage}\tconflict space.txt\n")), "{text}");
                }
            }
        }
    }
    for args in [
        &["ls-files", "--deleted"][..],
        &["ls-files", "--stage", "--eol"],
        &["ls-files", "--stage", "--", "ascii.txt"],
        &["ls-files", "--stage", "-s"],
        &["ls-files", "--cached", "-c"],
        &["ls-files", "--stage=full"],
    ] {
        refuses(&primary, args);
    }
    for cwd in [&primary.join("nested"), &primary.join(".git"), admin, &bare] {
        refuses(cwd, &["ls-files", "--stage"]);
    }
    let override_result = command(native, &linked, &scope, &["ls-files", "--stage"])
        .env("GIT_INDEX_FILE", primary.join(".git/index")).output().unwrap();
    assert!(!override_result.status.success() && override_result.stdout.is_empty(), "{override_result:?}");
    assert_eq!(ref_inventory_snapshot(&scope), before);

    let exact = ["ls-files", "--stage", "-z", "--", files[0]];
    for args in [
        &["ls-files", "--stage", "-z", "--", "nested"][..],
        &["ls-files", "--stage", "-z", "--", "*.txt"],
        &["ls-files", "--stage", "-z", "--", ":(literal)ascii.txt"],
        &["ls-files", "--stage", "-z", "--", "ascii.txt", "space name.txt"],
        &["ls-files", "--stage", "-z", "--", "conflict space.txt"],
    ] {
        refuses(&primary, args);
    }
    for cwd in [&linked, &primary.join("nested")] {
        refuses(cwd, &exact);
    }
    let override_result = command(native, &primary, &scope, &exact)
        .env("GIT_INDEX_FILE", primary.join(".git/index")).output().unwrap();
    assert!(!override_result.status.success() && override_result.stdout.is_empty(), "{override_result:?}");
    assert_eq!(ref_inventory_snapshot(&scope), before);

    git(&primary, &["config", "--local", "core.quotePath", "false"]);
    let before = ref_inventory_snapshot(&scope);
    for cwd in [&primary, &linked] {
        compare(cwd, &["--cached"]);
        compare(cwd, &["--stage"]);
    }
    assert_eq!(ref_inventory_snapshot(&scope), before);

    git(&primary, &["update-index", "--index-version", "4"]);
    let before = ref_inventory_snapshot(&scope);
    assert!(!git(&primary, &["ls-files", "--stage"]).is_empty());
    refuses(&primary, &["ls-files", "--stage"]);
    assert_eq!(ref_inventory_snapshot(&scope), before);
    println!("{format}: 40 index-listing stock comparisons; 20 empty-output refusals; metadata unchanged");
}

fn primary_bare_worktree_relative_c_fixture(stock: &Path, native: &Path, root: &Path) {
    let cases = [
        ("--is-bare-repository", "--is-inside-work-tree", b"false\ntrue\n"),
        ("--is-inside-work-tree", "--is-bare-repository", b"true\nfalse\n"),
    ];
    for format in ["sha1", "sha256"] {
        let repo = root.join(format);
        fs::create_dir_all(repo.join("nested space/child")).unwrap();
        let object_format = format!("--object-format={format}");
        checked(run(stock, &repo, root, &["init", "-q", "--template=", &object_format]));

        let before = ref_inventory_snapshot(&repo);
        for (first, second, expected) in cases {
            let args = ["-C", "./nested space/child/", "rev-parse", first, second];
            for exe in [stock, native] {
                let result = run(exe, &repo, root, &args);
                assert_eq!(result.status.code(), Some(0), "{format}: {args:?}: {result:?}");
                assert_eq!(result.stdout, expected.as_slice(), "{format}: {args:?}: {result:?}");
                assert!(result.stderr.is_empty(), "{format}: {args:?}: {result:?}");
            }
        }
        assert_eq!(ref_inventory_snapshot(&repo), before);
        println!("{format}: 2 nested relative -C bare/worktree stock comparisons; metadata unchanged");
    }
}

fn primary_root_prefix_relative_c_fixture(stock: &Path, native: &Path, root: &Path) {
    let repo = root.join("sha1");
    fs::create_dir_all(repo.join("nested space/child")).unwrap();
    checked(run(stock, &repo, root, &["init", "-q", "--template=", "--object-format=sha1"]));

    let before = ref_inventory_snapshot(&repo);
    let top = repo.to_str().unwrap().replace('\\', "/");
    let cases = [
        ("--show-toplevel", "--show-prefix", format!("{top}\nnested space/child/\n")),
        ("--show-prefix", "--show-toplevel", format!("nested space/child/\n{top}\n")),
    ];
    for (first, second, expected) in cases {
        let args = ["-C", "./nested space/child/", "rev-parse", first, second];
        for exe in [stock, native] {
            let result = run(exe, &repo, root, &args);
            assert_eq!(result.status.code(), Some(0), "{args:?}: {result:?}");
            assert_eq!(result.stdout, expected.as_bytes(), "{args:?}: {result:?}");
            assert!(result.stderr.is_empty(), "{args:?}: {result:?}");
        }
    }
    assert_eq!(ref_inventory_snapshot(&repo), before);
    println!("sha1: 2 nested relative -C root/prefix stock comparisons; metadata unchanged");
}

fn primary_absolute_git_dir_relative_c_fixture(stock: &Path, native: &Path, root: &Path) {
    for format in ["sha1", "sha256"] {
        let repo = root.join(format);
        fs::create_dir_all(repo.join("nested space/child")).unwrap();
        let object_format = format!("--object-format={format}");
        checked(run(stock, &repo, root, &["init", "-q", "--template=", &object_format]));
        let before = ref_inventory_snapshot(&repo);
        let expected = format!("{}/.git\n", repo.to_str().unwrap().replace('\\', "/"));
        for location in ["./", "./nested space/child/"] {
            let args = ["-C", location, "rev-parse", "--absolute-git-dir"];
            for exe in [stock, native] {
                let result = run(exe, &repo, root, &args);
                assert_eq!(result.status.code(), Some(0), "{format}: {args:?}: {result:?}");
                assert_eq!(result.stdout, expected.as_bytes(), "{format}: {args:?}: {result:?}");
                assert!(result.stderr.is_empty(), "{format}: {args:?}: {result:?}");
            }
        }
        assert_eq!(ref_inventory_snapshot(&repo), before);
        println!("{format}: 2 absolute Git directory comparisons with relative -C; metadata unchanged");
    }
}

fn primary_prefix_relative_c_fixture(stock: &Path, native: &Path, root: &Path) {
    for format in ["sha1", "sha256"] {
        let repo = root.join(format);
        fs::create_dir_all(repo.join("nested space/child")).unwrap();
        let object_format = format!("--object-format={format}");
        checked(run(stock, &repo, root, &["init", "-q", "--template=", &object_format]));

        let before = ref_inventory_snapshot(&repo);
        let args = ["-C", "./nested space/child/", "rev-parse", "--show-prefix"];
        for exe in [stock, native] {
            let result = run(exe, &repo, root, &args);
            assert_eq!(result.status.code(), Some(0), "{format}: {exe:?}: {result:?}");
            assert_eq!(result.stdout, b"nested space/child/\n", "{format}: {exe:?}: {result:?}");
            assert!(result.stderr.is_empty(), "{format}: {exe:?}: {result:?}");
        }
        assert_eq!(ref_inventory_snapshot(&repo), before);
        println!("{format}: nested relative -C prefix stock comparison; metadata unchanged");
    }
}

fn primary_cdup_relative_c_fixture(stock: &Path, native: &Path, root: &Path) {
    for format in ["sha1", "sha256"] {
        let repo = root.join(format);
        fs::create_dir_all(repo.join("nested space/child")).unwrap();
        let object_format = format!("--object-format={format}");
        checked(run(stock, &repo, root, &["init", "-q", "--template=", &object_format]));

        let before = ref_inventory_snapshot(&repo);
        let args = ["-C", "./nested space/child/", "rev-parse", "--show-cdup"];
        for exe in [stock, native] {
            let result = run(exe, &repo, root, &args);
            assert_eq!(result.status.code(), Some(0), "{format}: {exe:?}: {result:?}");
            assert_eq!(result.stdout, b"../../\n", "{format}: {exe:?}: {result:?}");
            assert!(result.stderr.is_empty(), "{format}: {exe:?}: {result:?}");
        }
        assert_eq!(ref_inventory_snapshot(&repo), before);
        println!("{format}: nested relative -C cdup stock comparison; metadata unchanged");
    }
}

fn primary_inside_prefix_relative_c_fixture(stock: &Path, native: &Path, root: &Path) {
    let cases = [
        ("--is-inside-work-tree", "--show-prefix", b"true\nnested space/child/\n"),
        ("--show-prefix", "--is-inside-work-tree", b"nested space/child/\ntrue\n"),
    ];
    for format in ["sha1", "sha256"] {
        let repo = root.join(format);
        fs::create_dir_all(repo.join("nested space/child")).unwrap();
        let object_format = format!("--object-format={format}");
        checked(run(stock, &repo, root, &["init", "-q", "--template=", &object_format]));

        let before = ref_inventory_snapshot(&repo);
        for (first, second, expected) in cases {
            let args = ["-C", "./nested space/child/", "rev-parse", first, second];
            for exe in [stock, native] {
                let result = run(exe, &repo, root, &args);
                assert_eq!(result.status.code(), Some(0), "{format}: {args:?}: {result:?}");
                assert_eq!(result.stdout, expected.as_slice(), "{format}: {args:?}: {result:?}");
                assert!(result.stderr.is_empty(), "{format}: {args:?}: {result:?}");
            }
        }
        assert_eq!(ref_inventory_snapshot(&repo), before);
        println!("{format}: 2 nested relative -C inside-work-tree and prefix stock comparisons; metadata unchanged");
    }
}

fn primary_unicode_location_fixture(stock: &Path, native: &Path, root: &Path, format: &str) {
    let scope = root.join(format);
    let repo = scope.join("étude checkout");
    let nested = repo.join("café").join("child");
    fs::create_dir_all(&nested).unwrap();
    checked(command(stock, &scope, &scope, &[
        "-C", repo.to_str().unwrap(), "init", "-qb", "main", &format!("--object-format={format}"),
    ]).stdin(std::process::Stdio::null()).output().unwrap());

    let before = ref_inventory_snapshot(&scope);
    let top = format!("{}\n", repo.to_str().unwrap().replace('\\', "/"));
    for (directory, prefix) in [(&repo, "\n"), (&nested, "café/child/\n")] {
        let paired = format!("{top}{prefix}");
        let reversed = format!("{prefix}{top}");
        for (flags, expected) in [
            (&["--show-toplevel"][..], top.as_bytes()),
            (&["--show-prefix"][..], prefix.as_bytes()),
            (&["--show-toplevel", "--show-prefix"][..], paired.as_bytes()),
            (&["--show-prefix", "--show-toplevel"][..], reversed.as_bytes()),
        ] {
            for exe in [stock, native] {
                let out = command(exe, &scope, &scope, &[
                    "-C", directory.to_str().unwrap(), "rev-parse",
                ]).args(flags).output().unwrap();
                assert_eq!(out.status.code(), Some(0), "{format}: {exe:?} {flags:?}: {out:?}");
                assert_eq!(out.stdout, expected, "{format}: {exe:?} {flags:?}");
                assert!(out.stderr.is_empty(), "{format}: {exe:?} {flags:?}: {out:?}");
                assert_eq!(ref_inventory_snapshot(&scope), before);
            }
        }
    }
    println!("{format}: eight exact primary unicode location comparisons; fixture unchanged");
}

enum WorktreeLocationScope {
    All,
    RootPrefix,
    LinkedRootPrefixAt,
    ChainedRootPrefix,
    PrefixCdup,
    BareWorktreePair,
    DefaultCommonDir,
    TopLevelFormats,
    Predicates,
    GitDir,
    Formats,
    Shallow,
    GitPath,
    PackedRefsPath,
    ShallowPath,
    InfoExcludePath,
    HeadLogPath,
    OrigHeadPath,
    CherryPickPath,
    SequencerPaths,
    MergePaths,
}

fn worktree_location_fixture(
    stock: &Path, native: &Path, root: &Path, format: &str, test_scope: WorktreeLocationScope,
) {
    let scope = root.join(format);
    let primary = scope.join("primary checkout");
    let linked = scope.join("linked checkout");
    let bare = scope.join("bare");
    for dir in [&primary, &bare] {
        fs::create_dir_all(dir).unwrap();
    }
    let object_format = format!("--object-format={format}");
    let git = |cwd: &Path, args: &[&str]| {
        checked(command(stock, cwd, &scope, args)
            .env("GIT_AUTHOR_NAME", "Fixture")
            .env("GIT_AUTHOR_EMAIL", "fixture@example.invalid")
            .env("GIT_COMMITTER_NAME", "Fixture")
            .env("GIT_COMMITTER_EMAIL", "fixture@example.invalid")
            .output().unwrap())
    };
    git(&primary, &["init", "-q", "-b", "main", &object_format]);
    fs::write(primary.join("tracked"), b"fixture\n").unwrap();
    git(&primary, &["add", "--", "tracked"]);
    git(&primary, &["commit", "-qm", "Fixture"]);
    git(&primary, &["worktree", "add", "-q", "--detach", linked.to_str().unwrap()]);
    git(&bare, &["init", "--bare", "-q", &object_format]);
    let bare_nested = bare.join("nested");
    fs::create_dir(&bare_nested).unwrap();

    let admin_bytes = git(&linked, &["rev-parse", "--absolute-git-dir"]);
    let admin = Path::new(std::str::from_utf8(&admin_bytes).unwrap().trim_end());
    let primary_git = primary.join(".git");
    let embedded_bare = primary.join("embedded-bare");
    fs::create_dir(&embedded_bare).unwrap();
    git(&embedded_bare, &["init", "--bare", "-q", &object_format]);
    let primary_nested = primary.join("nested space/caf├⌐");
    let linked_nested = linked.join("nested space/caf├⌐");
    for path in [&primary_nested, &linked_nested] {
        fs::create_dir_all(path).unwrap();
    }

    if matches!(test_scope, WorktreeLocationScope::All | WorktreeLocationScope::PrefixCdup) {
        let primary_child = primary.join("nested space/child");
        let linked_child = linked.join("nested space/child");
        for child in [&primary_child, &linked_child] {
            fs::create_dir_all(child).unwrap();
        }
        let before = ref_inventory_snapshot(&scope);
        for (cwd, prefix, up) in [
            (&primary, "", ""),
            (&primary_child, "nested space/child/", "../../"),
            (&linked, "", ""),
            (&linked_child, "nested space/child/", "../../"),
        ] {
            for (first, second, expected) in [
                ("--show-cdup", "--show-prefix", format!("{up}\n{prefix}\n")),
                ("--show-prefix", "--show-cdup", format!("{prefix}\n{up}\n")),
            ] {
                let args = ["rev-parse", first, second];
                let oracle = run(stock, cwd, &scope, &args);
                let actual = run(native, cwd, &scope, &args);
                assert_eq!(oracle.status.code(), Some(0), "{cwd:?}: {args:?}: {oracle:?}");
                assert_eq!(actual.status.code(), oracle.status.code(), "{cwd:?}: {args:?}: {actual:?}");
                assert_eq!(oracle.stdout, expected.as_bytes(), "{cwd:?}: {args:?}");
                assert_eq!(actual.stdout, oracle.stdout, "{cwd:?}: {args:?}");
                assert!(oracle.stderr.is_empty() && actual.stderr.is_empty(), "{oracle:?} {actual:?}");
            }
        }
        assert_eq!(ref_inventory_snapshot(&scope), before);
        println!("{format}: 8 prefix/cdup stock comparisons; metadata unchanged");
        if matches!(test_scope, WorktreeLocationScope::PrefixCdup) {
            return;
        }
    }

    if matches!(test_scope, WorktreeLocationScope::All | WorktreeLocationScope::ChainedRootPrefix) {
        let before = ref_inventory_snapshot(&scope);
        let args = [
            "-C", linked.to_str().unwrap(), "-C", "nested space/./caf├⌐",
            "rev-parse", "--show-toplevel", "--show-prefix",
        ];
        let expected = run(stock, &primary_nested, &scope, &args);
        let actual = run(native, &primary_nested, &scope, &args);
        assert_eq!(expected.status.code(), Some(0), "{format} {args:?}: {expected:?}");
        assert_eq!(actual.status.code(), Some(0), "{format} {args:?}: {actual:?}");
        assert!(expected.stderr.is_empty() && actual.stderr.is_empty(), "{format} {args:?}");
        let mut location = git(&linked, &["rev-parse", "--show-toplevel"]);
        location.extend_from_slice("nested space/caf├⌐/\n".as_bytes());
        assert_eq!(expected.stdout, location, "{format} resolved checkout and prefix");
        assert_eq!(actual.stdout, expected.stdout, "{format} {args:?}");
        let absolute = linked_nested.to_str().unwrap();
        for (first, second) in [(absolute, ""), ("", absolute)] {
            let args = ["-C", first, "-C", second, "rev-parse", "--show-toplevel", "--show-prefix"];
            let stock_result = run(stock, &primary_nested, &scope, &args);
            let native_result = run(native, &primary_nested, &scope, &args);
            assert_eq!(stock_result.status.code(), Some(0), "{format} {args:?}: {stock_result:?}");
            assert_eq!(native_result.status.code(), Some(0), "{format} {args:?}: {native_result:?}");
            assert!(stock_result.stderr.is_empty() && native_result.stderr.is_empty(), "{format} {args:?}");
            assert_eq!(stock_result.stdout, expected.stdout, "{format} {args:?}");
            assert_eq!(native_result.stdout, stock_result.stdout, "{format} {args:?}");
        }

        let missing = scope.join("missing checkout");
        for (first, second) in [
            (primary.to_str().unwrap(), absolute),
            (missing.to_str().unwrap(), absolute),
            ("", ""),
            ("", "nested space/caf├⌐"),
            (absolute, ".."),
        ] {
            let args = ["-C", first, "-C", second, "rev-parse", "--show-toplevel", "--show-prefix"];
            let result = run(native, &linked, &scope, &args);
            assert!(!result.status.success(), "{format} {args:?}: {result:?}");
            assert!(result.stdout.is_empty(), "{format} {args:?}: {result:?}");
        }

        assert_eq!(ref_inventory_snapshot(&scope), before);
        println!("{format}: 3 chained linked worktree stock comparisons; 5 empty-output refusals; metadata unchanged");
        if matches!(test_scope, WorktreeLocationScope::ChainedRootPrefix) {
            return;
        }
    }

    if matches!(test_scope, WorktreeLocationScope::All | WorktreeLocationScope::TopLevelFormats) {
        let unborn = scope.join("unborn checkout");
        let unborn_nested = unborn.join("nested");
        fs::create_dir_all(&unborn_nested).unwrap();
        git(&unborn, &["init", "-q", "-b", "main", &object_format]);
        assert!(!unborn.join(".git/index").exists());
        assert!(!unborn.join(".git/refs/heads/main").exists());
        let before = ref_inventory_snapshot(&scope);
        for (cwd, relative) in [
            (&primary, b"./\n".as_slice()),
            (&primary_nested, b"../../\n".as_slice()),
            (&linked, b"./\n".as_slice()),
            (&linked_nested, b"../../\n".as_slice()),
            (&unborn, b"./\n".as_slice()),
            (&unborn_nested, b"../\n".as_slice()),
        ] {
            let absolute = git(cwd, &["rev-parse", "--show-toplevel"]);
            let admin = git(cwd, &["rev-parse", "--absolute-git-dir"]);
            for (query, expected) in [
                (&["--path-format=absolute", "--show-toplevel"][..], absolute.as_slice()),
                (&["--path-format=relative", "--show-toplevel"][..], relative),
                (&["--absolute-git-dir"][..], admin.as_slice()),
            ] {
                let mut args = vec!["-C", cwd.to_str().unwrap(), "rev-parse"];
                args.extend_from_slice(query);
                for exe in [stock, native] {
                    let result = run(exe, &primary, &scope, &args);
                    assert_eq!(result.status.code(), Some(0), "{format} {args:?}: {result:?}");
                    assert_eq!(result.stdout, expected, "{format} {args:?}");
                    assert!(result.stderr.is_empty(), "{format} {args:?}: {result:?}");
                }
            }
        }
        for (cwd, expected) in [(&unborn, b".git\n".as_slice()), (&unborn_nested, b"../.git\n".as_slice())] {
            for exe in [stock, native] {
                let args = ["-C", cwd.to_str().unwrap(), "rev-parse", "--git-common-dir"];
                let result = run(exe, &primary, &scope, &args);
                assert_eq!(result.status.code(), Some(0), "{format} {args:?}: {result:?}");
                assert_eq!(result.stdout, expected, "{format} {args:?}");
                assert!(result.stderr.is_empty(), "{format} {args:?}: {result:?}");
            }
        }
        for flag in ["--absolute-git-dir", "--show-toplevel"] {
            let result = run(native, &embedded_bare, &scope, &["rev-parse", flag]);
            assert!(!result.status.success(), "{format} {flag}: {result:?}");
            assert!(result.stdout.is_empty(), "{format} {flag}: {result:?}");
        }
        assert_eq!(ref_inventory_snapshot(&scope), before);
        println!("{format}: 20 path-format and unborn common-directory stock comparisons; 2 empty-output bare refusals; metadata unchanged");
        if matches!(test_scope, WorktreeLocationScope::TopLevelFormats) {
            return;
        }
    }

    if matches!(test_scope, WorktreeLocationScope::All | WorktreeLocationScope::DefaultCommonDir) {
        let before = ref_inventory_snapshot(&scope);
        let primary_dir = git(&primary, &["rev-parse", "--absolute-git-dir"]);
        assert_ne!(primary_dir, admin_bytes);
        for (cwd, private, shared) in [
            (&primary, primary_dir.as_slice(), b".git\n".as_slice()),
            (&primary_nested, primary_dir.as_slice(), b"../../.git\n".as_slice()),
            (&linked, admin_bytes.as_slice(), primary_dir.as_slice()),
            (&linked_nested, admin_bytes.as_slice(), primary_dir.as_slice()),
        ] {
            for (flag, expected) in [("--absolute-git-dir", private), ("--git-common-dir", shared)] {
                let args = ["-C", cwd.to_str().unwrap(), "rev-parse", flag];
                for exe in [stock, native] {
                    let result = run(exe, &primary, &scope, &args);
                    assert_eq!(result.status.code(), Some(0), "{format} {args:?}: {result:?}");
                    assert_eq!(result.stdout, expected, "{format} {args:?}");
                    assert!(result.stderr.is_empty(), "{format} {args:?}: {result:?}");
                }
            }
        }
        assert_eq!(ref_inventory_snapshot(&scope), before);
        println!("{format}: 8 private/common directory stock comparisons; metadata unchanged");
        if matches!(test_scope, WorktreeLocationScope::DefaultCommonDir) {
            return;
        }
    }

    if matches!(test_scope, WorktreeLocationScope::All | WorktreeLocationScope::BareWorktreePair) {
        let before = ref_inventory_snapshot(&scope);
        for (flags, worktree_bytes, bare_bytes) in [
            (&["--is-bare-repository"][..], b"false\n".as_slice(), b"true\n".as_slice()),
            (&["--is-bare-repository", "--is-inside-work-tree"][..], b"false\ntrue\n".as_slice(), b"true\nfalse\n".as_slice()),
            (&["--is-inside-work-tree", "--is-bare-repository"][..], b"true\nfalse\n".as_slice(), b"false\ntrue\n".as_slice()),
        ] {
            let args = [&["rev-parse"][..], flags].concat();
            for cwd in [&primary, &linked] {
                for exe in [stock, native] {
                    let result = run(exe, cwd, &scope, &args);
                    assert_eq!(result.status.code(), Some(0), "{format} {args:?}: {result:?}");
                    assert_eq!(result.stdout, worktree_bytes, "{format} {args:?} at {cwd:?}");
                    assert!(result.stderr.is_empty(), "{format} {args:?}: {result:?}");
                }
            }
            let oracle = run(stock, &bare, &scope, &args);
            assert_eq!(oracle.status.code(), Some(0), "{oracle:?}");
            assert_eq!(oracle.stdout, bare_bytes);
            assert!(oracle.stderr.is_empty(), "{oracle:?}");
            let result = run(native, &bare, &scope, &args);
            assert!(!result.status.success() && result.stdout.is_empty(), "{result:?}");
        }
        assert_eq!(ref_inventory_snapshot(&scope), before);
        println!("{format}: 6 bare/worktree stock comparisons; 3 ordinary bare refusals; metadata unchanged");
        if matches!(test_scope, WorktreeLocationScope::BareWorktreePair) {
            return;
        }
    }

    if matches!(test_scope, WorktreeLocationScope::All | WorktreeLocationScope::RootPrefix) {
        let before = ref_inventory_snapshot(&scope);
        for (checkout, nested) in [(&primary, &primary_nested), (&linked, &linked_nested)] {
            let root = git(checkout, &["rev-parse", "--show-toplevel"]);
            for (cwd, prefix) in [
                (checkout, b"\n".as_slice()),
                (nested, "nested space/caf├⌐/\n".as_bytes()),
            ] {
                for (first, second, expected) in [
                    ("--show-toplevel", "--show-prefix", [root.as_slice(), prefix].concat()),
                    ("--show-prefix", "--show-toplevel", [prefix, root.as_slice()].concat()),
                ] {
                    let args = ["rev-parse", first, second];
                    for exe in [stock, native] {
                        let result = run(exe, cwd, &scope, &args);
                        assert_eq!(result.status.code(), Some(0), "{format} {args:?}: {result:?}");
                        assert_eq!(result.stdout, expected, "{format} {args:?} at {cwd:?}");
                        assert!(result.stderr.is_empty(), "{format} {args:?}: {result:?}");
                    }
                }
            }
        }
        for (first, second) in [
            ("--show-toplevel", "--show-prefix"),
            ("--show-prefix", "--show-toplevel"),
        ] {
            let args = ["rev-parse", first, second];
            for cwd in [&bare, &primary_git] {
                let result = run(native, cwd, &scope, &args);
                assert!(!result.status.success() && result.stdout.is_empty(), "{result:?}");
            }
            let result = command(native, &primary, &scope, &args)
                .env("GIT_COMMON_DIR", &primary_git).output().unwrap();
            assert!(!result.status.success() && result.stdout.is_empty(), "{result:?}");
        }
        assert_eq!(ref_inventory_snapshot(&scope), before);
        println!("{format}: 8 root/prefix stock comparisons; 6 empty-output refusals; metadata unchanged");
        if matches!(test_scope, WorktreeLocationScope::RootPrefix) {
            return;
        }
    }

    if matches!(test_scope, WorktreeLocationScope::All | WorktreeLocationScope::LinkedRootPrefixAt) {
        let before = ref_inventory_snapshot(&scope);
        let root = git(&linked, &["rev-parse", "--show-toplevel"]);
        for (target, prefix) in [
            (&linked, b"\n".as_slice()),
            (&linked_nested, "nested space/caf├⌐/\n".as_bytes()),
        ] {
            for (first, second, expected) in [
                ("--show-toplevel", "--show-prefix", [root.as_slice(), prefix].concat()),
                ("--show-prefix", "--show-toplevel", [prefix, root.as_slice()].concat()),
            ] {
                let args = ["-C", target.to_str().unwrap(), "rev-parse", first, second];
                for exe in [stock, native] {
                    let result = run(exe, &primary, &scope, &args);
                    assert_eq!(result.status.code(), Some(0), "{format} {args:?}: {result:?}");
                    assert_eq!(result.stdout, expected, "{format} {args:?}");
                    assert!(result.stderr.is_empty(), "{format} {args:?}: {result:?}");
                }
            }
        }
        assert_eq!(ref_inventory_snapshot(&scope), before);
        println!("{format}: 4 linked -C root/prefix stock comparisons; checkout unchanged");
        if matches!(test_scope, WorktreeLocationScope::LinkedRootPrefixAt) {
            return;
        }
    }

    if matches!(
        test_scope, WorktreeLocationScope::All | WorktreeLocationScope::GitPath
            | WorktreeLocationScope::PackedRefsPath | WorktreeLocationScope::HeadLogPath
            | WorktreeLocationScope::OrigHeadPath | WorktreeLocationScope::MergePaths | WorktreeLocationScope::ShallowPath
            | WorktreeLocationScope::InfoExcludePath | WorktreeLocationScope::CherryPickPath | WorktreeLocationScope::SequencerPaths
    ) {
        let unborn = scope.join("unborn");
        fs::create_dir(&unborn).unwrap();
        if matches!(test_scope, WorktreeLocationScope::InfoExcludePath) {
            git(&unborn, &["init", "-q", "--template=", &object_format]);
        } else {
            git(&unborn, &["init", "-q", &object_format]);
        }
        assert!(!unborn.join(".git/index").exists());
        let before = ref_inventory_snapshot(&scope);
        let forms: &[&[&str]] = &[&[], &["--path-format=absolute"], &["--path-format=relative"]];
        let compare = |cwd: &Path, prefix: &[&str], name: &str| {
            for format_flag in forms {
                let args = [prefix, &["rev-parse"], format_flag, &["--git-path", name]].concat();
                let oracle = run(stock, cwd, &scope, &args);
                let actual = run(native, cwd, &scope, &args);
                assert_eq!(oracle.status.code(), Some(0), "{format}: {cwd:?}: {args:?}: {oracle:?}");
                assert_eq!(actual.status.code(), oracle.status.code(), "{format}: {cwd:?}: {args:?}: {actual:?}");
                assert_eq!(actual.stdout, oracle.stdout, "{format}: {cwd:?}: {args:?}");
                assert!(oracle.stderr.is_empty() && actual.stderr.is_empty(), "{oracle:?} {actual:?}");
            }
        };
        if matches!(test_scope, WorktreeLocationScope::ShallowPath) {
            let shallow = primary_git.join("shallow");
            assert!(!unborn.join(".git/shallow").exists() && !shallow.exists());
            compare(&unborn, &[], "shallow");
            for cwd in [&primary, &primary_nested, &linked, &linked_nested] {
                compare(cwd, &[], "shallow");
            }
            compare(&primary, &["-C", linked_nested.to_str().unwrap()], "shallow");
            assert_eq!(ref_inventory_snapshot(&scope), before);

            let head = git(&primary, &["rev-parse", "HEAD"]);
            fs::write(&shallow, head).unwrap();
            let before = ref_inventory_snapshot(&scope);
            compare(&linked_nested, &[], "shallow");
            let query = ["rev-parse", "--git-path", "shallow"];
            for cwd in [&bare, &primary_git, admin] {
                let result = run(native, cwd, &scope, &query);
                assert!(!result.status.success() && result.stdout.is_empty(), "{format}: {cwd:?}: {result:?}");
            }
            for args in [
                &["rev-parse", "--git-path", "shallow.extra"][..],
                &["rev-parse", "--git-path", "shallow", "--show-prefix"][..],
            ] {
                let result = run(native, &primary, &scope, args);
                assert!(!result.status.success() && result.stdout.is_empty(), "{format}: {args:?}: {result:?}");
            }
            let overridden = command(native, &linked, &scope, &query)
                .env("GIT_COMMON_DIR", &primary_git).output().unwrap();
            assert!(!overridden.status.success() && overridden.stdout.is_empty(), "{overridden:?}");
            assert_eq!(ref_inventory_snapshot(&scope), before);
            println!("{format}: 21 shallow path stock comparisons; 6 empty-output refusals; fixture paths and bytes unchanged");
            return;
        }
        if matches!(test_scope, WorktreeLocationScope::SequencerPaths) {
            let paths = ["REVERT_HEAD", "sequencer"];
            for name in paths {
                assert!(!primary_git.join(name).exists() && !admin.join(name).exists());
                compare(&primary, &[], name);
                compare(&linked_nested, &[], name);
            }
            assert_eq!(ref_inventory_snapshot(&scope), before);

            fs::write(admin.join("REVERT_HEAD"), git(&linked, &["rev-parse", "HEAD"])).unwrap();
            fs::create_dir(admin.join("sequencer")).unwrap();
            let before = ref_inventory_snapshot(&scope);
            for name in paths {
                compare(&primary_nested, &[], name);
                compare(&linked, &[], name);
                compare(&primary, &["-C", linked_nested.to_str().unwrap()], name);
            }
            let args = ["rev-parse", "--git-path", "sequencer/todo"];
            let out = run(native, &linked, &scope, &args);
            assert!(!out.status.success() && out.stdout.is_empty(), "{format}: {out:?}");
            assert_eq!(ref_inventory_snapshot(&scope), before);
            println!("{format}: 30 revert and sequencer comparisons and 1 refusal; fixture unchanged");
            return;
        }
        if matches!(test_scope, WorktreeLocationScope::CherryPickPath) {
            let name = "CHERRY_PICK_HEAD";
            assert!(!primary_git.join(name).exists() && !admin.join(name).exists());
            compare(&primary, &[], name);
            compare(&linked_nested, &[], name);
            assert_eq!(ref_inventory_snapshot(&scope), before);

            // Materialize the ordinary marker in the private linked Git directory.
            let head = git(&linked, &["rev-parse", "HEAD"]);
            fs::write(admin.join(name), head).unwrap();
            let before = ref_inventory_snapshot(&scope);
            compare(&primary_nested, &[], name);
            compare(&linked, &[], name);
            compare(&primary, &["-C", linked_nested.to_str().unwrap()], name);
            let args = ["rev-parse", "--git-path", "REBASE_HEAD"];
            let out = run(native, &linked, &scope, &args);
            assert!(!out.status.success() && out.stdout.is_empty(), "{format}: {out:?}");
            assert_eq!(ref_inventory_snapshot(&scope), before);
            println!("{format}: 15 cherry-pick path comparisons and 1 refusal; fixture unchanged");
            return;
        }
        if matches!(test_scope, WorktreeLocationScope::InfoExcludePath) {
            let name = "info/exclude";
            assert!(!unborn.join(".git").join(name).exists());
            compare(&unborn, &[], name);
            assert_eq!(ref_inventory_snapshot(&scope), before);

            let exclude = primary_git.join(name);
            fs::create_dir_all(exclude.parent().unwrap()).unwrap();
            fs::write(&exclude, b"fixture-artifact\n").unwrap();
            let before = ref_inventory_snapshot(&scope);
            for cwd in [&primary, &primary_nested, &linked, &linked_nested] {
                compare(cwd, &[], name);
            }
            compare(&primary, &["-C", linked_nested.to_str().unwrap()], name);

            let args = ["rev-parse", "--git-path", "info/attributes"];
            let result = run(native, &linked_nested, &scope, &args);
            assert!(!result.status.success() && result.stdout.is_empty(), "{format}: {result:?}");
            assert_eq!(ref_inventory_snapshot(&scope), before);
            println!("{format}: 18 info/exclude path stock comparisons; 1 empty-output refusal; fixture paths and bytes unchanged");
            return;
        }
        if matches!(test_scope, WorktreeLocationScope::MergePaths) {
            let names = ["MERGE_HEAD", "MERGE_MSG", "MERGE_MODE"];
            for name in names {
                assert!(!primary_git.join(name).exists() && !admin.join(name).exists());
                compare(&primary, &[], name);
                compare(&linked_nested, &[], name);
            }
            assert_eq!(ref_inventory_snapshot(&scope), before);

            git(&primary, &["switch", "-qc", "merge-path-side"]);
            fs::write(primary.join("side"), b"side fixture\n").unwrap();
            git(&primary, &["add", "--", "side"]);
            git(&primary, &["commit", "-qm", "Side fixture"]);
            git(&primary, &["switch", "-q", "main"]);
            git(&primary, &["merge", "-q", "--no-edit", "--no-commit", "--no-ff", "merge-path-side"]);
            for name in names {
                assert!(primary_git.join(name).is_file() && !admin.join(name).exists());
            }
            git(&linked, &["merge", "-q", "--no-edit", "--no-commit", "--no-ff", "merge-path-side"]);
            let before = ref_inventory_snapshot(&scope);
            for name in names {
                assert!(admin.join(name).is_file());
                compare(&primary_nested, &[], name);
                compare(&linked, &[], name);
                compare(&primary, &["-C", linked_nested.to_str().unwrap()], name);
            }

            for args in [
                &["rev-parse", "--git-path", "MERGE_AUTOSTASH"][..],
                &["rev-parse", "--git-path", "MERGE_HEAD", "--show-prefix"][..],
            ] {
                let result = run(native, &linked, &scope, args);
                assert!(!result.status.success() && result.stdout.is_empty(), "{format}: {result:?}");
            }
            assert_eq!(ref_inventory_snapshot(&scope), before);
            println!("{format}: 45 merge path stock comparisons; 2 empty-output refusals; fixture paths and bytes unchanged");
            return;
        }
        if matches!(test_scope, WorktreeLocationScope::PackedRefsPath) {
            assert!(!unborn.join(".git/packed-refs").exists());
            compare(&unborn, &[], "packed-refs");
            assert_eq!(ref_inventory_snapshot(&scope), before);

            git(&primary, &["pack-refs", "--all"]);
            assert!(primary_git.join("packed-refs").is_file());
            let before = ref_inventory_snapshot(&scope);
            for cwd in [&primary, &primary_nested, &linked, &linked_nested] {
                compare(cwd, &[], "packed-refs");
            }
            compare(&primary, &["-C", "nested space/caf├⌐"], "packed-refs");
            compare(&primary, &["-C", linked_nested.to_str().unwrap()], "packed-refs");

            let format_args = ["rev-parse", "--show-object-format"];
            let expected = format!("{format}\n");
            for cwd in [&primary, &linked] {
                for exe in [stock, native] {
                    let result = run(exe, cwd, &scope, &format_args);
                    assert_eq!(result.status.code(), Some(0), "{format}: {cwd:?}: {result:?}");
                    assert_eq!(result.stdout, expected.as_bytes(), "{format}: {cwd:?}");
                    assert!(result.stderr.is_empty(), "{result:?}");
                }
            }
            for cwd in [&bare, &embedded_bare, &primary_git, admin] {
                let args = ["rev-parse", "--git-path", "packed-refs"];
                let actual = run(native, cwd, &scope, &args);
                assert!(!actual.status.success() && actual.stdout.is_empty(), "{format}: {cwd:?}: {actual:?}");
            }
            assert_eq!(ref_inventory_snapshot(&scope), before);
            println!("{format}: 21 packed-refs path and 2 storage-format stock comparisons; 4 empty-output refusals; metadata unchanged");
            return;
        }
        if matches!(test_scope, WorktreeLocationScope::OrigHeadPath) {
            let primary_marker = primary_git.join("ORIG_HEAD");
            let linked_marker = admin.join("ORIG_HEAD");
            let unborn_marker = unborn.join(".git/ORIG_HEAD");
            assert!(!primary_marker.exists() && !unborn_marker.exists());
            for cwd in [&unborn, &primary, &linked] {
                compare(cwd, &[], "ORIG_HEAD");
            }
            assert_eq!(ref_inventory_snapshot(&scope), before);
            assert!(!primary_marker.exists() && !unborn_marker.exists());

            // Stock Git creates each marker in its own checkout without moving HEAD.
            git(&primary, &["reset", "--soft", "HEAD"]);
            git(&linked, &["reset", "--soft", "HEAD"]);
            let marker_bytes = fs::read(&primary_marker).unwrap();
            assert_eq!(marker_bytes, fs::read(&linked_marker).unwrap());
            let before = ref_inventory_snapshot(&scope);
            for cwd in [&primary, &primary_nested, &linked, &linked_nested] {
                compare(cwd, &[], "ORIG_HEAD");
            }
            compare(&primary, &["-C", linked_nested.to_str().unwrap()], "ORIG_HEAD");
            assert_eq!(ref_inventory_snapshot(&scope), before);
            assert_eq!(fs::read(&primary_marker).unwrap(), marker_bytes);
            assert_eq!(fs::read(&linked_marker).unwrap(), marker_bytes);
            assert!(!unborn_marker.exists());

            let result = run(native, &linked, &scope, &["rev-parse", "--git-path", "orig_head"]);
            assert!(!result.status.success() && result.stdout.is_empty(), "{result:?}");
            println!("{format}: 24 ORIG_HEAD stock comparisons; 1 empty-output refusal; metadata unchanged");
            return;
        }

        if matches!(test_scope, WorktreeLocationScope::HeadLogPath) {
            assert!(!unborn.join(".git/logs/HEAD").exists());
            compare(&unborn, &[], "logs/HEAD");
            for cwd in [&primary, &primary_nested, &linked, &linked_nested] {
                compare(cwd, &[], "logs/HEAD");
                compare(cwd, &[], "objects");
            }
            compare(&primary, &["-C", linked_nested.to_str().unwrap()], "logs/HEAD");

            let query = ["rev-parse", "--git-path", "logs/HEAD"];
            for cwd in [&bare, &embedded_bare, &primary_git, admin] {
                let actual = run(native, cwd, &scope, &query);
                assert!(!actual.status.success() && actual.stdout.is_empty(), "{format}: {cwd:?}: {actual:?}");
            }
            let object_args = ["rev-parse", "--git-path", "objects"];
            let overridden = command(native, &linked, &scope, &object_args)
                .env("GIT_OBJECT_DIRECTORY", primary_git.join("objects"))
                .output().unwrap();
            assert!(!overridden.status.success() && overridden.stdout.is_empty(), "{overridden:?}");
            assert_eq!(ref_inventory_snapshot(&scope), before);
            println!("{format}: 18 HEAD-log path and 12 objects path stock comparisons; 5 empty-output refusals; metadata unchanged");
            return;
        }
        for name in ["HEAD", "index", "config", "objects", "refs"] {
            for cwd in [&primary, &primary_nested, &linked, &linked_nested] {
                compare(cwd, &[], name);
            }
            compare(&primary, &["-C", "nested space/caf├⌐"], name);
            compare(&primary, &["-C", linked_nested.to_str().unwrap()], name);
        }
        compare(&unborn, &[], "index");

        let query = ["rev-parse", "--git-path", "index"];
        let refuses = |cwd: &Path, args: &[&str]| {
            let actual = run(native, cwd, &scope, args);
            assert!(!actual.status.success() && actual.stdout.is_empty(), "{format}: {cwd:?}: {args:?}: {actual:?}");
        };
        for cwd in [&bare, &embedded_bare, &primary_git, admin] {
            refuses(cwd, &query);
        }
        for args in [
            &["rev-parse", "--git-path"][..],
            &["rev-parse", "--git-path=HEAD"],
            &["rev-parse", "--git-path", "head"],
            &["rev-parse", "--git-path", "config.worktree"],
            &["rev-parse", "--git-path", "refs/heads/main"],
            &["rev-parse", "--git-path", "HEAD", "--path-format=relative"],
            &["rev-parse", "--path-format=unknown", "--git-path", "HEAD"],
            &["rev-parse", "--git-path", "HEAD", "--git-path", "index"],
            &["rev-parse", "--show-toplevel", "--git-path", "index"],
        ] {
            refuses(&primary, args);
        }
        for key in ["GIT_INDEX_FILE", "GIT_COMMON_DIR", "GIT_OBJECT_DIRECTORY"] {
            let actual = command(native, &linked, &scope, &query)
                .env(key, &primary_git).output().unwrap();
            assert!(!actual.status.success() && actual.stdout.is_empty(), "{actual:?}");
        }
        assert_eq!(ref_inventory_snapshot(&scope), before);
        println!("{format}: 93 git-path stock comparisons; 16 empty-output refusals; metadata unchanged");
    }
    if matches!(test_scope, WorktreeLocationScope::GitPath) {
        return;
    }

    if matches!(test_scope, WorktreeLocationScope::All | WorktreeLocationScope::Shallow) {
        let query = ["rev-parse", "--is-shallow-repository"];
        let compare = |cwd: &Path, args: &[&str], expected: &[u8]| {
            let oracle = run(stock, cwd, &scope, args);
            let actual = run(native, cwd, &scope, args);
            assert_eq!(oracle.status.code(), Some(0), "{format}: {cwd:?}: {args:?}: {oracle:?}");
            assert_eq!(actual.status.code(), oracle.status.code(), "{format}: {cwd:?}: {args:?}: {actual:?}");
            assert_eq!(oracle.stdout, expected);
            assert_eq!(actual.stdout, oracle.stdout, "{format}: {cwd:?}: {args:?}");
            assert!(oracle.stderr.is_empty() && actual.stderr.is_empty(), "{oracle:?} {actual:?}");
        };
        let compare_layouts = |expected: &[u8]| {
            let before = ref_inventory_snapshot(&scope);
            for cwd in [&primary, &primary_nested, &linked, &linked_nested] {
                compare(cwd, &query, expected);
            }
            compare(&primary, &["-C", "nested space/caf├⌐", query[0], query[1]], expected);
            compare(&primary, &["-C", linked_nested.to_str().unwrap(), query[0], query[1]], expected);
            assert_eq!(ref_inventory_snapshot(&scope), before);
        };
        let refuses = |cwd: &Path, args: &[&str]| {
            let actual = run(native, cwd, &scope, args);
            assert!(!actual.status.success() && actual.stdout.is_empty(), "{format}: {cwd:?}: {args:?}: {actual:?}");
        };
        compare_layouts(b"false\n");
        let before = ref_inventory_snapshot(&scope);
        for cwd in [&bare, &embedded_bare, &primary_git, admin] {
            refuses(cwd, &query);
        }
        refuses(&primary, &["rev-parse", "--is-shallow-repository", "HEAD"]);
        for key in ["GIT_SHALLOW_FILE", "GIT_COMMON_DIR"] {
            let actual = command(native, &linked, &scope, &query)
                .env(key, &primary_git).output().unwrap();
            assert!(!actual.status.success() && actual.stdout.is_empty(), "{actual:?}");
        }
        assert_eq!(ref_inventory_snapshot(&scope), before);

        let tip = git(&primary, &["rev-parse", "HEAD"]);
        let marker = primary_git.join("shallow");
        fs::write(&marker, &tip).unwrap();
        compare_layouts(b"true\n");
        fs::write(&marker, tip.strip_suffix(b"\n").unwrap()).unwrap();
        compare_layouts(b"true\n");

        fs::write(&marker, b"").unwrap();
        let before = ref_inventory_snapshot(&scope);
        assert_eq!(git(&linked, &query), b"true\n");
        refuses(&primary, &query);
        refuses(&linked, &query);
        assert_eq!(ref_inventory_snapshot(&scope), before);

        fs::write(&marker, b"short\n").unwrap();
        let before = ref_inventory_snapshot(&scope);
        let oracle = run(stock, &linked, &scope, &query);
        assert_eq!(oracle.status.code(), Some(128), "{oracle:?}");
        assert!(oracle.stdout.is_empty(), "{oracle:?}");
        refuses(&linked, &query);
        assert_eq!(ref_inventory_snapshot(&scope), before);

        let wrong_width = if format == "sha1" { 64 } else { 40 };
        fs::write(&marker, format!("{}\n", "a".repeat(wrong_width))).unwrap();
        let before = ref_inventory_snapshot(&scope);
        refuses(&linked, &query);
        assert_eq!(ref_inventory_snapshot(&scope), before);

        fs::write(&marker, &tip).unwrap();
        let other_link = scope.join("marker-link");
        fs::hard_link(&marker, &other_link).unwrap();
        let before = ref_inventory_snapshot(&scope);
        refuses(&linked, &query);
        assert_eq!(ref_inventory_snapshot(&scope), before);

        // Keep the marker controls outside either checkout for the remaining
        // location tests.
        fs::rename(&marker, scope.join("retained-marker")).unwrap();
        fs::create_dir(&marker).unwrap();
        let before = ref_inventory_snapshot(&scope);
        refuses(&linked, &query);
        assert_eq!(ref_inventory_snapshot(&scope), before);
        fs::rename(&marker, scope.join("retained-marker-directory")).unwrap();
        println!("{format}: 18 shallow-query stock comparisons; 13 empty-output refusals; metadata unchanged");
    }
    if matches!(test_scope, WorktreeLocationScope::Shallow) {
        return;
    }

    if matches!(test_scope, WorktreeLocationScope::All | WorktreeLocationScope::Formats) {
        let reftable = scope.join("reftable");
        let bom = scope.join("utf8-bom");
        for path in [&reftable, &bom] {
            fs::create_dir(path).unwrap();
        }
        git(&reftable, &["init", "-q", "--ref-format=reftable", &object_format]);
        git(&bom, &["init", "-q", &object_format]);
        let config = bom.join(".git/config");
        let config_bytes = fs::read(&config).unwrap();
        fs::write(&config, [&b"\xef\xbb\xbf"[..], &config_bytes].concat()).unwrap();
        let before = ref_inventory_snapshot(&scope);
        let flags = [
            ("--show-ref-format", "files"),
            ("--show-object-format", format),
            ("--show-object-format=storage", format),
            ("--show-object-format=input", format),
            ("--show-object-format=output", format),
        ];
        let compare = |cwd: &Path, args: &[&str], expected: &str| {
            let oracle = run(stock, cwd, &scope, args);
            let actual = run(native, cwd, &scope, args);
            assert_eq!(oracle.status.code(), Some(0), "{format}: {cwd:?}: {args:?}: {oracle:?}");
            assert_eq!(actual.status.code(), oracle.status.code(), "{format}: {cwd:?}: {args:?}: {actual:?}");
            assert_eq!(oracle.stdout, format!("{expected}\n").as_bytes());
            assert_eq!(actual.stdout, oracle.stdout, "{format}: {cwd:?}: {args:?}");
            assert!(oracle.stderr.is_empty() && actual.stderr.is_empty(), "{oracle:?} {actual:?}");
        };
        for (flag, expected) in flags {
            for cwd in [&primary, &primary_nested, &linked, &linked_nested] {
                compare(cwd, &["rev-parse", flag], expected);
            }
            compare(&primary, &["-C", "nested space/caf├⌐", "rev-parse", flag], expected);
            compare(&primary, &["-C", linked_nested.to_str().unwrap(), "rev-parse", flag], expected);
        }

        let query = ["rev-parse", "--show-ref-format"];
        let refuses = |cwd: &Path, args: &[&str]| {
            let actual = run(native, cwd, &scope, args);
            assert!(!actual.status.success() && actual.stdout.is_empty(), "{format}: {cwd:?}: {args:?}: {actual:?}");
        };
        assert_eq!(git(&reftable, &query), b"reftable\n");
        assert_eq!(git(&bom, &query), b"files\n");
        for cwd in [&bare, &embedded_bare, &primary_git, admin, &reftable, &bom] {
            refuses(cwd, &query);
        }
        for args in [
            &["rev-parse", "--show-ref-format=files"][..],
            &["rev-parse", "--show-ref-format", "--show-object-format"],
            &["rev-parse", "--show-ref-format", "HEAD"],
            &["rev-parse", "--show-object-format=unknown"],
        ] {
            refuses(&primary, args);
        }
        let overridden = command(native, &linked, &scope, &query)
            .env("GIT_COMMON_DIR", &primary_git).output().unwrap();
        assert!(!overridden.status.success() && overridden.stdout.is_empty(), "{overridden:?}");
        assert_eq!(ref_inventory_snapshot(&scope), before);
        println!("{format}: 30 repository-format stock comparisons; 11 empty-output refusals; metadata unchanged");
    }
    if matches!(test_scope, WorktreeLocationScope::Formats) {
        return;
    }
    let metadata_before = ref_inventory_snapshot(&scope);
    if !matches!(test_scope, WorktreeLocationScope::Predicates) {
        let forms: &[&[&str]] = &[
            &["--git-dir"],
            &["--path-format=absolute", "--git-dir"],
            &["--path-format=relative", "--git-dir"],
            &["--path-format=relative", "--git-common-dir"],
        ];
        let compare = |cwd: &Path, args: &[&str]| {
            let oracle = run(stock, cwd, &scope, args);
            let actual = run(native, cwd, &scope, args);
            assert_eq!(oracle.status.code(), Some(0), "{format}: {args:?}: {oracle:?}");
            assert_eq!(actual.status.code(), oracle.status.code(), "{format}: {args:?}: {actual:?}");
            assert_eq!(actual.stdout, oracle.stdout, "{format}: {cwd:?}: {args:?}");
            assert!(oracle.stderr.is_empty() && actual.stderr.is_empty());
        };
        for path in [&primary, &primary_nested, &linked, &linked_nested] {
            for flags in forms {
                compare(path, &[&["rev-parse"][..], flags].concat());
            }
        }
        for flags in forms {
            compare(&primary, &[&["-C", linked_nested.to_str().unwrap(), "rev-parse"][..], flags].concat());
            compare(&primary, &[&["-C", "nested space/caf├⌐", "rev-parse"][..], flags].concat());
        }
        compare(&linked_nested, &["rev-parse", "--absolute-git-dir"]);
        compare(&linked_nested, &["rev-parse", "--path-format=absolute", "--git-common-dir"]);

        for path in [&bare, &embedded_bare, &primary_git, &admin.to_path_buf()] {
            for flags in forms {
                let result = run(native, path, &scope, &[&["rev-parse"][..], flags].concat());
                assert!(!result.status.success() && result.stdout.is_empty(), "{format}: {path:?}: {result:?}");
            }
        }
        for flags in forms {
            let args = [&["rev-parse"][..], flags].concat();
            let result = command(native, &linked, &scope, &args)
                .env("GIT_COMMON_DIR", &primary_git).output().unwrap();
            assert!(!result.status.success() && result.stdout.is_empty(), "{format}: {result:?}");
        }
        assert_eq!(ref_inventory_snapshot(&scope), metadata_before);
        println!("{format}: 26 Git directory stock comparisons; 20 empty-output refusals; metadata unchanged");
    }
    if matches!(test_scope, WorktreeLocationScope::GitDir) {
        return;
    }
    let predicates = ["--is-bare-repository", "--is-inside-git-dir"];
    let compare_predicate = |cwd: &Path, args: &[&str]| {
        let oracle = run(stock, cwd, &scope, args);
        let actual = run(native, cwd, &scope, args);
        assert_eq!(oracle.status.code(), Some(0), "{format}: {oracle:?}");
        assert_eq!(actual.status.code(), oracle.status.code(), "{format}: {actual:?}");
        assert_eq!(oracle.stdout, b"false\n", "{format}: {args:?}");
        assert_eq!(actual.stdout, oracle.stdout, "{format}: {args:?}");
        assert!(actual.stderr.is_empty() && oracle.stderr.is_empty(), "{format}: {actual:?}");
    };
    for path in [&primary, &primary_nested, &linked, &linked_nested] {
        for flag in predicates {
            compare_predicate(path, &["rev-parse", flag]);
        }
    }
    for flag in predicates {
        compare_predicate(&primary, &["-C", linked_nested.to_str().unwrap(), "rev-parse", flag]);
    }

    let object_dir = primary_git.join("objects");
    for path in [&bare, &bare_nested, &embedded_bare, &primary_git, &object_dir, &admin.to_path_buf()] {
        for flag in predicates {
            let args = ["rev-parse", flag];
            let oracle = run(stock, path, &scope, &args);
            let actual = run(native, path, &scope, &args);
            assert_eq!(oracle.status.code(), Some(0), "{format}: {path:?}: {oracle:?}");
            assert!(oracle.stdout == b"true\n" || oracle.stdout == b"false\n", "{oracle:?}");
            if flag == "--is-inside-git-dir" {
                assert_eq!(oracle.stdout, b"true\n", "{format}: {path:?}");
            }
            assert!(oracle.stderr.is_empty(), "{oracle:?}");
            assert!(!actual.status.success() && actual.stdout.is_empty(), "{format}: {path:?}: {actual:?}");
        }
    }
    for flag in predicates {
        let actual = command(native, &linked, &scope, &["rev-parse", flag])
            .env("GIT_COMMON_DIR", &primary_git).output().unwrap();
        assert!(!actual.status.success() && actual.stdout.is_empty(), "{actual:?}");
    }
    assert_eq!(ref_inventory_snapshot(&scope), metadata_before);
    println!("{format}: 10 worktree predicate stock comparisons; 14 empty-output refusals; metadata unchanged");
    if matches!(test_scope, WorktreeLocationScope::Predicates) {
        return;
    }

    let protected = [
        primary_git.join("HEAD"), primary_git.join("config"), primary_git.join("index"),
        primary_git.join("refs/heads/main"), admin.join("HEAD"), admin.join("index"),
        admin.join("commondir"), admin.join("gitdir"), linked.join(".git"), bare.join("HEAD"),
        bare.join("config"),
    ];
    let snapshot = || protected.each_ref().map(|path| fs::read(path).unwrap());
    let before = snapshot();
    let flags = ["--show-prefix", "--show-cdup", "--is-inside-work-tree"];
    for checkout in [&primary, &linked] {
        let one = checkout.join("nested space");
        let two = one.join("caf├⌐");
        fs::create_dir_all(&two).unwrap();
        for cwd in [checkout, &one, &two] {
            for flag in flags {
                let args = ["rev-parse", flag];
                assert_eq!(
                    checked(run(native, cwd, &scope, &args)),
                    git(cwd, &args),
                    "{format} {flag} at {}", cwd.display(),
                );
            }
        }
    }
    let explicit = linked.join("nested space/caf├⌐");
    for flag in flags {
        let args = ["-C", explicit.to_str().unwrap(), "rev-parse", flag];
        assert_eq!(checked(run(native, &primary, &scope, &args)), git(&primary, &args));
    }

    for cwd in [&bare, &bare_nested, &primary_git] {
        for flag in flags {
            let result = run(native, cwd, &scope, &["rev-parse", flag]);
            assert!(!result.status.success() && result.stdout.is_empty(), "{result:?}");
        }
    }
    for flag in flags {
        let override_result = command(native, &linked, &scope, &["rev-parse", flag])
            .env("GIT_COMMON_DIR", &primary_git).output().unwrap();
        assert!(!override_result.status.success() && override_result.stdout.is_empty());
    }
    let paired_flags = [
        ["--is-inside-work-tree", "--show-prefix"],
        ["--show-prefix", "--is-inside-work-tree"],
    ];
    let nested = primary.join("nested space");
    for (cwd, expected) in [
        (&primary, [b"true\n\n".as_slice(), b"\ntrue\n".as_slice()]),
        (&nested, [b"true\nnested space/\n".as_slice(), b"nested space/\ntrue\n".as_slice()]),
    ] {
        for ([first, second], bytes) in paired_flags.into_iter().zip(expected) {
            let args = ["rev-parse", first, second];
            for exe in [stock, native] {
                let result = run(exe, cwd, &scope, &args);
                assert_eq!(result.status.code(), Some(0), "{format} {args:?}: {result:?}");
                assert_eq!(result.stdout, bytes, "{format} {args:?}");
                assert!(result.stderr.is_empty(), "{format} {args:?}: {result:?}");
            }
        }
    }
    let args = ["rev-parse", "--is-inside-work-tree", "--show-prefix"];
    let result = run(native, &bare, &scope, &args);
    assert!(!result.status.success() && result.stdout.is_empty(), "{result:?}");
    let result = command(native, &primary, &scope, &args)
        .env("GIT_COMMON_DIR", &primary_git).output().unwrap();
    assert!(!result.status.success() && result.stdout.is_empty(), "{result:?}");

    assert_eq!(snapshot(), before);
    println!("{format}: 25 worktree-location byte comparisons; 14 empty-output refusals; metadata unchanged");
}



fn staged_blob_size_fixture(
    stock: &Path, native: &Path, root: &Path, format: &str, typed_only: bool,
) {
    use std::io::Write;

    let scope = root.join(format);
    let primary = scope.join("primary");
    let linked = scope.join("linked");
    let bare = scope.join("bare");
    for cwd in [&primary, &bare] {
        fs::create_dir_all(cwd).unwrap();
    }
    let git = |cwd: &Path, args: &[&str]| {
        checked(command(stock, cwd, &scope, args)
            .env("GIT_AUTHOR_NAME", "Fixture")
            .env("GIT_AUTHOR_EMAIL", "fixture@example.invalid")
            .env("GIT_COMMITTER_NAME", "Fixture")
            .env("GIT_COMMITTER_EMAIL", "fixture@example.invalid")
            .output().unwrap())
    };
    let git_id = |args: &[&str]| {
        String::from_utf8(git(&primary, args)).unwrap().trim_end().to_owned()
    };
    let object_format = format!("--object-format={format}");
    git(&primary, &["init", "-q", "-b", "main", &object_format]);
    git(&bare, &["init", "-q", "--bare", &object_format]);
    git(&primary, &["commit", "--allow-empty", "-qm", "Fixture"]);
    git(&primary, &["worktree", "add", "-q", "--detach", linked.to_str().unwrap()]);

    let files = [
        ("data.bin", &b"\0\xff\x80A\r\n\0Z"[..]),
        ("caf├⌐.txt", "caf├⌐ without a newline".as_bytes()),
        ("empty", &b""[..]),
    ];
    for (path, bytes) in files {
        fs::write(primary.join(path), bytes).unwrap();
    }
    git(&primary, &["add", "--", "data.bin", "caf├⌐.txt", "empty"]);
    let blob_ids = files.map(|(path, _)| git_id(&["rev-parse", &format!(":{path}")]));
    for (path, _) in files {
        fs::write(primary.join(path), b"the working copy has a different length\n").unwrap();
    }

    git(&primary, &["tag", "-a", "binary-tag", "-m", "tag", &blob_ids[0]]);
    let tag = git_id(&["rev-parse", "binary-tag"]);
    let commit = git_id(&["rev-parse", "HEAD"]);
    let tree = git_id(&["rev-parse", "HEAD^{tree}"]);

    let before = ref_inventory_snapshot(&scope);
    let compare = |cwd: &Path, args: &[&str], expected: Option<&[u8]>| {
        let stock_args: Vec<_> = args.iter().copied().filter(|arg| *arg != "--exact-blob").collect();
        let oracle = run(stock, cwd, &scope, &stock_args);
        let actual = run(native, cwd, &scope, args);
        assert_eq!(oracle.status.code(), Some(0), "{format}: {args:?}: {oracle:?}");
        assert_eq!(actual.status.code(), oracle.status.code(), "{format}: {args:?}: {actual:?}");
        if let Some(expected) = expected {
            assert_eq!(oracle.stdout, expected, "{format}: {args:?}");
        }
        assert_eq!(actual.stdout, oracle.stdout, "{format}: {args:?}");
        assert!(actual.stderr.is_empty() && oracle.stderr.is_empty(), "{actual:?} {oracle:?}");
    };
    for ((_, bytes), id) in files.iter().zip(&blob_ids) {
        compare(&primary, &["cat-file", "-s", "--exact-blob", id], Some(format!("{}\n", bytes.len()).as_bytes()));
    }
    compare(&scope, &["-C", "primary", "cat-file", "-s", "--exact-blob", &blob_ids[2]], Some(b"0\n"));
    compare(&primary, &["cat-file", "-s", "HEAD"], None);

    let refuses = |cwd: &Path, args: &[&str]| {
        let actual = run(native, cwd, &scope, args);
        assert!(!actual.status.success() && actual.stdout.is_empty(), "{format}: {cwd:?}: {args:?}: {actual:?}");
    };
    for ((_, bytes), id) in files.iter().zip(&blob_ids) {
        compare(&primary, &["cat-file", "blob", id], Some(bytes));
        let size = format!("{}\n", bytes.len());
        compare(&primary, &["cat-file", "-s", id], Some(size.as_bytes()));
    }
    compare(&scope, &["-C", "primary", "cat-file", "blob", &blob_ids[0]], Some(files[0].1));
    for operand in ["HEAD", &commit, &tree, &tag] {
        refuses(&primary, &["cat-file", "blob", operand]);
    }
    refuses(&linked, &["cat-file", "blob", &blob_ids[0]]);
    assert_eq!(ref_inventory_snapshot(&scope), before);
    println!("{format}: 4 typed blob and 3 ordinary size stock comparisons; 5 typed refusals; metadata unchanged");
    if typed_only {
        return;
    }

    let oversize = primary.join("oversize.bin");
    let mut file = fs::File::create(oversize).unwrap();
    file.write_all(b"\xff").unwrap();
    file.set_len((16 << 20) + 1).unwrap();
    drop(file);
    let too_large = git_id(&["hash-object", "-w", "--", "oversize.bin"]);
    let before = ref_inventory_snapshot(&scope);
    let binary_id = &blob_ids[0];
    let missing = "f".repeat(binary_id.len());
    let wrong_width = "a".repeat(if format == "sha1" { 64 } else { 40 });
    for operand in [
        "HEAD", "binary-tag", &binary_id[..12], &missing, &wrong_width,
        &commit, &tree, &tag, &too_large,
    ] {
        refuses(&primary, &["cat-file", "-s", "--exact-blob", operand]);
    }
    for cwd in [&linked, &bare, &primary.join(".git")] {
        refuses(cwd, &["cat-file", "-s", "--exact-blob", binary_id]);
    }
    refuses(&primary, &["cat-file", "-s", "--exact-blob", binary_id, "--filters"]);
    refuses(&primary, &["cat-file", "-s", "--exact-blob"]);
    refuses(&primary, &["cat-file", "-s", "--exact-blob", "--exact-blob", binary_id]);
    refuses(&primary, &["cat-file", "-s", binary_id, "--exact-blob"]);
    refuses(&primary, &["cat-file", "-s", &format!("--exact-blob={binary_id}")]);
    let overridden = command(native, &primary, &scope, &["cat-file", "-s", "--exact-blob", binary_id])
        .env("GIT_OBJECT_DIRECTORY", primary.join(".git/objects")).output().unwrap();
    assert!(!overridden.status.success() && overridden.stdout.is_empty(), "{overridden:?}");
    assert_eq!(ref_inventory_snapshot(&scope), before);
    println!("{format}: 5 staged blob size stock comparisons; 18 empty-output refusals; metadata unchanged");
}

fn staged_blob_bytes_fixture(stock: &Path, native: &Path, root: &Path, format: &str) {
    use std::io::Write;

    let scope = root.join(format);
    fs::create_dir(&scope).unwrap();
    let git = |args: &[&str]| checked(run(stock, &scope, &scope, args));
    let object_format = format!("--object-format={format}");
    git(&["init", "-q", "-b", "main", &object_format]);
    let binary = b"\0\xff\x80A\r\n\0Z";
    let text = "caf├⌐ without a newline".as_bytes();
    for (name, contents) in [("staged.bin", &binary[..]), ("text.txt", text), ("empty", &b""[..])] {
        fs::write(scope.join(name), contents).unwrap();
    }
    git(&["add", "--", "staged.bin", "text.txt", "empty"]);
    let binary_id = String::from_utf8(git(&["rev-parse", ":staged.bin"])).unwrap();
    let binary_id = binary_id.trim_end();
    git(&["tag", "binary-object", binary_id]);
    fs::write(scope.join("staged.bin"), b"working file differs").unwrap();

    let jumbo = scope.join("oversize.bin");
    let mut file = fs::File::create(&jumbo).unwrap();
    file.write_all(b"\xff").unwrap();
    file.set_len((16 << 20) + 1).unwrap();
    drop(file);
    let large_id = String::from_utf8(git(&["hash-object", "-w", "--", "oversize.bin"])).unwrap();
    let large_id = large_id.trim_end();

    let before = ref_inventory_snapshot(&scope);
    let compare = |args: &[&str]| {
        let oracle = run(stock, &scope, &scope, args);
        let actual = run(native, &scope, &scope, args);
        assert_eq!(oracle.status.code(), Some(0), "{format}: {args:?}: {oracle:?}");
        assert_eq!(actual.status.code(), oracle.status.code(), "{format}: {args:?}: {actual:?}");
        assert_eq!(actual.stdout, oracle.stdout, "{format}: {args:?}");
        assert!(oracle.stderr.is_empty() && actual.stderr.is_empty(), "{oracle:?} {actual:?}");
        actual.stdout
    };
    let refuses = |args: &[&str]| {
        let result = run(native, &scope, &scope, args);
        assert!(!result.status.success() && result.stdout.is_empty(), "{format}: {args:?}: {result:?}");
    };
    let listing = compare(&["ls-files", "--stage", "-z"]);
    for (name, expected) in [("staged.bin", &binary[..]), ("text.txt", text), ("empty", &b""[..])] {
        let header = listing.split(|&byte| byte == 0)
            .find_map(|record| {
                let tab = record.iter().position(|&byte| byte == b'\t')?;
                (&record[tab + 1..] == name.as_bytes()).then_some(&record[..tab])
            }).unwrap();
        let id = std::str::from_utf8(header).unwrap().split_ascii_whitespace().nth(1).unwrap();
        assert_eq!(id.len(), if format == "sha1" { 40 } else { 64 });
        assert_eq!(compare(&["cat-file", "-p", id]), expected);
    }
    let missing = "f".repeat(binary_id.len());
    for selector in ["binary-object", &binary_id[..12], &missing, large_id] {
        refuses(&["cat-file", "-p", selector]);
    }
    assert_eq!(git(&["cat-file", "-s", large_id]), b"16777217\n");
    let overridden = command(native, &scope, &scope, &["cat-file", "-p", binary_id])
        .env("GIT_OBJECT_DIRECTORY", scope.join(".git/objects")).output().unwrap();
    assert!(!overridden.status.success() && overridden.stdout.is_empty(), "{overridden:?}");
    assert_eq!(ref_inventory_snapshot(&scope), before);
    println!("{format}: 4 staged blob stock comparisons; 5 empty-output refusals; metadata unchanged");
}

fn utf8_tree_text_fixture(stock: &Path, native: &Path, root: &Path, format: &str) {
    let scope = root.join(format);
    fs::create_dir(&scope).unwrap();
    let git = |args: &[&str]| checked(run(stock, &scope, &scope, args));
    git(&["init", "-q", "-b", "main", &format!("--object-format={format}")]);
    let name = "caf\u{e9} note.txt";
    fs::write(scope.join(name), b"ordinary text\n").unwrap();
    git(&["add", "--", name]);
    let tree = String::from_utf8(git(&["write-tree"])).unwrap();
    let tree = tree.trim_end();
    let blob = String::from_utf8(git(&["rev-parse", ":caf\u{e9} note.txt"])).unwrap();
    let blob = blob.trim_end();

    for quote in [true, false] {
        if !quote {
            git(&["config", "--local", "core.quotePath", "false"]);
        }
        let before = ref_inventory_snapshot(&scope);
        let text = if quote { r#""caf\303\251 note.txt""# } else { name };
        let expected = format!("100644 blob {blob}\t{text}\n");
        let args = ["ls-tree", tree];
        for exe in [stock, native] {
            let out = run(exe, &scope, &scope, &args);
            assert_eq!(out.status.code(), Some(0), "{format}: {exe:?} {out:?}");
            assert!(out.stderr.is_empty());
            assert_eq!(out.stdout, expected.as_bytes(), "{format}: {exe:?}");
            assert_eq!(ref_inventory_snapshot(&scope), before);
        }
    }
    println!("{format}: two UTF-8 tree text comparisons; fixture unchanged");
}

fn quoted_tree_name_fixture(stock: &Path, native: &Path, root: &Path, format: &str) {
    use std::{io::Write, process::Stdio};

    let scope = root.join(format);
    fs::create_dir(&scope).unwrap();
    let git = |args: &[&str]| checked(run(stock, &scope, &scope, args));
    git(&["init", "-q", "-b", "main", &format!("--object-format={format}")]);
    fs::write(scope.join("fixture.txt"), b"ordinary text\n").unwrap();
    let blob = git(&["hash-object", "-w", "fixture.txt"]);
    let blob = std::str::from_utf8(&blob).unwrap().trim_end();
    // Form an ordinary Git tree without checking out a name that Windows cannot store.
    let mut mktree = command(stock, &scope, &scope, &["mktree", "-z"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    write!(
        mktree.stdin.take().unwrap(),
        "100644 blob {blob}\tplain name.txt\0         100644 blob {blob}\tquote\"name.txt\0"
    )
    .unwrap();
    let tree = checked(mktree.wait_with_output().unwrap());
    let tree = std::str::from_utf8(&tree).unwrap().trim_end();

    let before = ref_inventory_snapshot(&scope);
    for (args, expected) in [
        (
            &["ls-tree", tree][..],
            format!("100644 blob {blob}\tplain name.txt\n100644 blob {blob}\t\"quote\\\"name.txt\"\n"),
        ),
        (
            &["ls-tree", "-z", tree][..],
            format!("100644 blob {blob}\tplain name.txt\0100644 blob {blob}\tquote\"name.txt\0"),
        ),
    ] {
        for (client, exe) in [("stock", stock), ("native", native)] {
            let result = run(exe, &scope, &scope, args);
            assert_eq!(result.status.code(), Some(0), "{format}: {client}: {args:?}: {result:?}");
            assert!(result.stderr.is_empty(), "{format}: {client}: {result:?}");
            assert_eq!(result.stdout, expected.as_bytes(), "{format}: {client}: {args:?}");
        }
    }
    assert_eq!(ref_inventory_snapshot(&scope), before);
    println!("{format}: quoted text and literal NUL tree listings match stock; metadata unchanged");
}

fn exact_tree_long_fixture(stock: &Path, native: &Path, root: &Path, format: &str) {
    let scope = root.join(format);
    let primary = scope.join("primary");
    fs::create_dir_all(primary.join("dir")).unwrap();
    let git = |args: &[&str]| checked(run(stock, &primary, &scope, args));
    let git_id = |args: &[&str]| String::from_utf8(git(args)).unwrap().trim_end().to_owned();
    git(&["init", "-q", "-b", "main", &format!("--object-format={format}")]);
    git(&["config", "--local", "core.autocrlf", "false"]);
    for (name, bytes) in [
        ("a file", &b"one\n"[..]),
        ("binary", &b"a\0b"[..]),
        ("dir/caf\u{e9}", &b"one\n"[..]),
        ("empty", &b""[..]),
        ("exec", &b"run me\n"[..]),
    ] {
        fs::write(primary.join(name), bytes).unwrap();
    }
    git(&["add", "--", "."]);
    git(&["update-index", "--chmod=+x", "--", "exec"]);
    checked(command(stock, &primary, &scope, &["commit", "-qm", "Fixture"])
        .env("GIT_AUTHOR_NAME", "Fixture")
        .env("GIT_AUTHOR_EMAIL", "fixture@example.invalid")
        .env("GIT_COMMITTER_NAME", "Fixture")
        .env("GIT_COMMITTER_EMAIL", "fixture@example.invalid")
        .output().unwrap());

    let tree = git_id(&["rev-parse", "HEAD^{tree}"]);
    let child = git_id(&["rev-parse", "HEAD:dir"]);
    let empty = checked(command(stock, &primary, &scope, &["mktree"])
        .stdin(std::process::Stdio::null()).output().unwrap());
    let empty = std::str::from_utf8(&empty).unwrap().trim_end();
    let one = git_id(&["rev-parse", "HEAD:a file"]);
    let binary = git_id(&["rev-parse", "HEAD:binary"]);
    let empty_blob = git_id(&["rev-parse", "HEAD:empty"]);
    let exec = git_id(&["rev-parse", "HEAD:exec"]);
    let text = format!(
        "100644 blob {one}       4\ta file\n100644 blob {binary}       3\tbinary\n\
         040000 tree {child}       -\tdir\n100644 blob {empty_blob}       0\tempty\n\
         100755 blob {exec}       7\texec\n"
    );
    let nul = text.replace('\n', "\0");
    let child_nul = format!("100644 blob {one}       4\tcaf\u{e9}\0");
    let packaging = format!("100644 blob {one}       4\ta file\0\
                             040000 tree {child}       -\tdir\0\
                             100755 blob {exec}       7\texec\0");
    let sizes = format!("100644 blob {binary}       3\tbinary\0\
                         100644 blob {empty_blob}       0\tempty\0");
    git(&["update-index", "--add", "--cacheinfo", &format!("100644,{one},copy file")]);
    let shared = git_id(&["write-tree"]);
    let shared_lf = format!("100644 blob {one}       4\ta file\n\
                             100644 blob {one}       4\tcopy file\n\
                             040000 tree {child}       -\tdir\n");
    let shared_nul = shared_lf.replace('\n', "\0");
    let before = ref_inventory_snapshot(&scope);
    for (cwd, args, expected) in [
        (&primary, &["ls-tree", "--long", &tree][..], text.as_bytes()),
        (&primary, &["ls-tree", "-l", &tree][..], text.as_bytes()),
        (&scope, &["-C", "primary", "ls-tree", "--long", &tree][..], text.as_bytes()),
        (&primary, &["ls-tree", "-l", "-z", &tree][..], nul.as_bytes()),
        (&primary, &["ls-tree", "-z", "--long", &child][..], child_nul.as_bytes()),
        (&primary, &["ls-tree", "--long", empty][..], &b""[..]),
        (&primary, &["ls-tree", "--long", "-z", empty][..], &b""[..]),
        (&scope, &["-C", "primary", "ls-tree", "--long", "-z", &tree, "--", "exec", "dir", "a file", "dir"][..],
            packaging.as_bytes()),
        (&primary, &["ls-tree", "-l", "-z", &tree, "--", "empty", "binary"][..], sizes.as_bytes()),
        (&primary, &["ls-tree", "-z", "-l", &tree, "--", "binary", "empty"][..], sizes.as_bytes()),
        (&primary, &["ls-tree", "--long", "-z", &tree, "--", "absent"][..], b"".as_slice()),
        (&primary, &["ls-tree", "--long", &shared, "--", "dir", "copy file", "a file", "copy file"][..],
            shared_lf.as_bytes()),
        (&primary, &["ls-tree", "-l", &shared, "--", "a file", "dir", "copy file"][..], shared_lf.as_bytes()),
        (&primary, &["ls-tree", "-l", "-z", &shared, "--", "dir", "copy file", "a file"][..], shared_nul.as_bytes()),
        (&primary, &["ls-tree", "--long", &tree, "--", "absent"][..], b"".as_slice()),
    ] {
        for exe in [stock, native] {
            let result = run(exe, cwd, &scope, args);
            assert_eq!(result.status.code(), Some(0), "{format}: {args:?}: {result:?}");
            assert_eq!(result.stdout, expected, "{format}: {args:?}");
            assert!(result.stderr.is_empty(), "{result:?}");
        }
    }
    for args in [
        &["ls-tree", "--long", "-z", &tree, "--"][..],
        &["ls-tree", "-l", "-z", &tree, "binary"][..],
        &["ls-tree", "--long", "-z", &tree, "--", "binary", "dir/child"][..],
        &["ls-tree", "-l", "-z", &tree, "--", "binary", "*.txt"][..],
        &["ls-tree", "--long", &tree, "--"][..],
        &["ls-tree", "--long", &child, "--", "caf\u{e9}"][..],
    ] {
        let result = run(native, &primary, &scope, args);
        assert_eq!(result.status.code(), Some(1), "{format}: {args:?}: {result:?}");
        assert!(result.stdout.is_empty());
    }
    assert_eq!(ref_inventory_snapshot(&scope), before);
    println!("{format}: 15 long ls-tree stock comparisons; 6 empty-output refusals; metadata unchanged");
}

fn unicode_tree_batch_fixture(stock: &Path, native: &Path, root: &Path, format: &str) {
    use std::{io::Write, process::Stdio};

    let scope = root.join(format);
    let primary = scope.join("a");
    fs::create_dir_all(&primary).unwrap();
    let leaf = "a caf\u{e9}.txt";
    let payload = b"Synthetic text payload\n";
    let stock_setup = |args: &[&str]| checked(run(stock, &primary, &scope, args));
    stock_setup(&["init", "-q", &format!("--object-format={format}")]);
    fs::write(primary.join(leaf), payload).unwrap();
    stock_setup(&["-c", "core.autocrlf=false", "add", "--", leaf]);
    let tree = String::from_utf8(stock_setup(&["write-tree"])).unwrap();
    let tree = tree.trim_end();

    // Pinned stock Git produced these direct blob IDs for the same fixture.
    let blob = match format {
        "sha1" => "a5796c5b96596310272012cbff36016a656cdfc8",
        "sha256" => "4a3f5d7ef3ec616f5af1d36c1a435bb0c695bcb8584a472099ca6db666ddecd8",
        _ => unreachable!(),
    };
    let before = ref_inventory_snapshot(&scope);
    let selection = run(native, &primary, &scope, &["ls-tree", "--object-only", "-z", tree, "--", leaf]);
    assert_eq!(selection.status.code(), Some(0), "{format} ls-tree: {selection:?}");
    assert!(selection.stderr.is_empty(), "{format} ls-tree: {selection:?}");
    assert_eq!(selection.stdout, format!("{blob}\0").as_bytes(), "{format}: exact selection");
    assert_eq!(ref_inventory_snapshot(&scope), before, "{format}: ls-tree changed the fixture");

    let mut child = command(native, &primary, &scope, &["cat-file", "--batch", "-Z"])
        .stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped())
        .spawn().unwrap();
    child.stdin.take().unwrap().write_all(&selection.stdout).unwrap();
    let batch = child.wait_with_output().unwrap();
    assert_eq!(batch.status.code(), Some(0), "{format} cat-file: {batch:?}");
    assert!(batch.stderr.is_empty(), "{format} cat-file: {batch:?}");
    let mut expected = format!("{blob} blob {}\0", payload.len()).into_bytes();
    expected.extend_from_slice(payload);
    expected.push(0);
    assert_eq!(batch.stdout, expected, "{format}: exact header, payload, and trailer");
    assert_eq!(ref_inventory_snapshot(&scope), before, "{format}: cat-file changed the fixture");
    println!(
        "{format}: Unicode tree selection fed {} exact bytes to batch; {} output bytes, both exits 0, empty stderr, fixture unchanged",
        selection.stdout.len(), batch.stdout.len(),
    );
}

fn cat_file_batch_check_fixture(stock: &Path, native: &Path, root: &Path, format: &str, mode: &str) {
    let packed = mode != "--cat-file-batch-check";
    let nul = mode == "--cat-file-batch-check-packed-nul";
    let type_size = mode == "--cat-file-batch-type-size";
    use std::{io::Write, process::Stdio};

    let scope = root.join(format);
    let primary = scope.join("primary");
    fs::create_dir_all(&primary).unwrap();
    let git = |args: &[&str]| {
        checked(command(stock, &primary, &scope, args)
            .env("GIT_AUTHOR_NAME", "Batch Fixture")
            .env("GIT_AUTHOR_EMAIL", "fixture@example.invalid")
            .env("GIT_COMMITTER_NAME", "Batch Fixture")
            .env("GIT_COMMITTER_EMAIL", "fixture@example.invalid")
            .env("GIT_AUTHOR_DATE", "2001-02-03T04:05:06Z")
            .env("GIT_COMMITTER_DATE", "2001-02-03T04:05:06Z")
            .output().unwrap())
    };
    let id = |args: &[&str]| String::from_utf8(git(args)).unwrap().trim_end().to_owned();
    git(&["init", "-q", "-b", "main", &format!("--object-format={format}")]);
    fs::write(primary.join("fixture.txt"), b"batch fixture\n").unwrap();
    fs::write(primary.join("unstored.txt"), b"not in the object store\n").unwrap();
    git(&["add", "--", "fixture.txt"]);
    git(&["commit", "-qm", "Batch fixture"]);
    git(&["tag", "-a", "fixture-tag", "-m", "Batch tag"]);
    let blob = id(&["rev-parse", "HEAD:fixture.txt"]);
    let tree = id(&["rev-parse", "HEAD^{tree}"]);
    let commit = id(&["rev-parse", "HEAD"]);
    let tag = id(&["rev-parse", "fixture-tag"]);
    let absent = id(&["hash-object", "unstored.txt"]).to_ascii_uppercase();
    let uppercase = blob.to_ascii_uppercase();
    let mut input = format!("{blob}\n{tree}\n{commit}\n{tag}\n{absent}\n{blob}\n{uppercase}\n");
    let mut loose_blob = None;
    let storage = if packed {
        git(&["repack", "-ad"]);
        let pack_dir = primary.join(".git/objects/pack");
        let pack_files: Vec<_> = fs::read_dir(pack_dir)
            .unwrap()
            .map(|entry| entry.unwrap().path())
            .collect();
        assert_eq!(pack_files.iter().filter(|path| path.extension().is_some_and(|ext| ext == "pack")).count(), 1);
        assert_eq!(pack_files.iter().filter(|path| path.extension().is_some_and(|ext| ext == "idx")).count(), 1);
        for object in [&blob, &tree, &commit, &tag] {
            let (prefix, suffix) = object.split_at(2);
            assert!(!primary.join(".git/objects").join(prefix).join(suffix).exists());
        }
        fs::write(primary.join("new-loose.txt"), b"new loose batch object\n").unwrap();
        let loose = id(&["hash-object", "-w", "new-loose.txt"]);
        let (prefix, suffix) = loose.split_at(2);
        assert!(primary.join(".git/objects").join(prefix).join(suffix).is_file());
        input.push_str(&format!("{loose}\n{loose}\n{}\n", loose.to_ascii_uppercase()));
        loose_blob = Some(loose);
        "packed with loose duplicates"
    } else {
        "loose"
    };
    let snapshot = ref_inventory_snapshot(&scope);
    let (args, terminator) = if nul {
        input = input.replace('\n', "\0");
        (&["cat-file", "--batch-check", "-Z"][..], '\0')
    } else if type_size {
        (&["cat-file", "--batch-check=%(objecttype) %(objectsize)"][..], '\n')
    } else {
        (&["cat-file", "--batch-check"][..], '\n')
    };
    let run_batch = |exe: &Path, request: &[u8]| {
        let mut child = command(exe, &primary, &scope, args)
            .stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped())
            .spawn().unwrap();
        child.stdin.take().unwrap().write_all(request).unwrap();
        let output = child.wait_with_output().unwrap();
        assert_eq!(ref_inventory_snapshot(&scope), snapshot);
        output
    };
    let batch = |exe: &Path| {
        let output = run_batch(exe, input.as_bytes());
        assert_eq!(output.status.code(), Some(0), "{format}: {output:?}");
        assert!(output.stderr.is_empty(), "{format}: {output:?}");
        output.stdout
    };
    let expected = batch(stock);
    let output = std::str::from_utf8(&expected).unwrap();
    assert!(output.ends_with(terminator));
    let rows: Vec<_> = output.split_terminator(terminator).collect();
    assert_eq!(rows.len(), if packed { 10 } else { 7 });
    for (row, (id, kind)) in rows.iter().zip([
        (&blob, "blob"), (&tree, "tree"), (&commit, "commit"), (&tag, "tag")
    ]) {
        let prefix = if type_size { format!("{kind} ") } else { format!("{id} {kind} ") };
        let size = row.strip_prefix(&prefix).unwrap();
        assert!(size.parse::<usize>().is_ok(), "{row}");
    }
    assert_eq!(rows[4], format!("{absent} missing"));
    assert_eq!(rows[5], rows[0]);
    assert_eq!(rows[6], rows[0]);
    if let Some(loose) = loose_blob {
        if type_size {
            assert_eq!(rows[7], "blob 23");
        } else {
            assert_eq!(rows[7], format!("{loose} blob 23"));
        }
        assert_eq!(rows[8], rows[7]);
        assert_eq!(rows[9], rows[7]);
    }
    assert_eq!(batch(native), expected, "{format}: exact batch stdout");
    if type_size {
        let refused = run_batch(native, format!("{blob}\nHEAD\n").as_bytes());
        assert!(refused.status.code().is_some_and(|code| code != 0));
        assert!(refused.stdout.is_empty(), "{format}: invalid ID wrote partial output");
    }
    if nul {
        let refused = run_batch(native, &input.as_bytes()[..input.len() - 1]);
        assert!(refused.status.code().is_some_and(|code| code != 0));
        assert!(refused.stdout.is_empty(), "{format}: unterminated batch wrote output");
    }
    let framing = if nul { "NUL" } else { "LF" };
    println!("{format}: {mode} {storage} {framing} stock comparison, {} ordered rows; repository contents unchanged", rows.len());
}

fn cat_file_binary_batch_fixture(stock: &Path, native: &Path, root: &Path, format: &str, mode: &str) {
    let command_nul = mode == "--cat-file-batch-command-nul";
    let nul = mode == "--cat-file-binary-batch-nul" || command_nul;
    let command_mode = mode == "--cat-file-batch-command" || command_nul;
    let mixed = nul || command_mode;
    use std::{io::Write, process::Stdio};

    let scope = root.join(format);
    let primary = scope.join("primary");
    fs::create_dir_all(&primary).unwrap();
    let git = |args: &[&str]| {
        checked(command(stock, &primary, &scope, args)
            .env("GIT_AUTHOR_NAME", "Binary Batch Fixture")
            .env("GIT_AUTHOR_EMAIL", "fixture@example.invalid")
            .env("GIT_COMMITTER_NAME", "Binary Batch Fixture")
            .env("GIT_COMMITTER_EMAIL", "fixture@example.invalid")
            .env("GIT_AUTHOR_DATE", "2001-02-03T04:05:06Z")
            .env("GIT_COMMITTER_DATE", "2001-02-03T04:05:06Z")
            .output().unwrap())
    };
    let id = |args: &[&str]| String::from_utf8(git(args)).unwrap().trim_end().to_owned();
    git(&["init", "-q", "-b", "main", &format!("--object-format={format}")]);
    let binary = b"local\0binary\xff\r\nlast\n";
    fs::write(primary.join("binary.bin"), binary).unwrap();
    fs::write(primary.join("empty.txt"), b"").unwrap();
    fs::write(primary.join("unstored.txt"), b"ordinary unstored fixture\n").unwrap();
    git(&["add", "--", "binary.bin", "empty.txt"]);
    git(&["commit", "-qm", "Binary batch fixture"]);
    git(&["tag", "-a", "fixture-tag", "-m", "Batch tag"]);

    let blob = id(&["rev-parse", "HEAD:binary.bin"]);
    let empty = id(&["rev-parse", "HEAD:empty.txt"]);
    let tree = id(&["rev-parse", "HEAD^{tree}"]);
    let commit = id(&["rev-parse", "HEAD"]);
    let tag = id(&["rev-parse", "fixture-tag"]);
    let missing = id(&["hash-object", "unstored.txt"]).to_ascii_uppercase();
    let terminator = if nul { '\0' } else { '\n' };
    let mut requests = format!(
        "{blob}{terminator}{tree}{terminator}{commit}{terminator}{tag}{terminator}{empty}{terminator}{missing}{terminator}{}{terminator}",
        blob.to_ascii_uppercase(),
    );
    let mut records = vec![
        (&blob, Some("blob")), (&tree, Some("tree")), (&commit, Some("commit")),
        (&tag, Some("tag")), (&empty, Some("blob")), (&missing, None), (&blob, Some("blob")),
    ];
    let loose;
    if mixed {
        git(&["repack", "-ad"]);
        let loose_payload = b"a\0b\n";
        fs::write(primary.join("new-loose.bin"), loose_payload).unwrap();
        loose = id(&["hash-object", "-w", "new-loose.bin"]);
        let (prefix, suffix) = loose.split_at(2);
        assert!(primary.join(".git/objects").join(prefix).join(suffix).is_file());
        assert_eq!(git(&["cat-file", "blob", &loose]), loose_payload);
        requests.push_str(&loose);
        requests.push(terminator);
        records.push((&loose, Some("blob")));
    }

    let mut framed = Vec::new();
    let mut metadata = Vec::new();
    if command_mode {
        requests.clear();
        records.push((&missing, None));
    }
    for (index, (selector, kind)) in records.into_iter().enumerate() {
        let contents = !command_mode || !matches!(index, 0 | 2 | 5);
        if command_mode {
            let verb = if contents { "contents" } else { "info" };
            let request_id = if index == 6 { blob.to_ascii_uppercase() } else { selector.clone() };
            requests.push_str(&format!("{verb} {request_id}{terminator}"));
        }
        if let Some(kind) = kind {
            let body = git(&["cat-file", kind, selector]);
            if selector == &blob {
                assert_eq!(body, binary);
            }
            if selector == &empty {
                assert!(body.is_empty());
            }
            let header = format!("{selector} {kind} {}{terminator}", body.len());
            metadata.extend_from_slice(header.as_bytes());
            framed.extend_from_slice(header.as_bytes());
            if contents {
                framed.extend_from_slice(&body);
                framed.push(terminator as u8);
            }
        } else {
            let header = format!("{selector} missing{terminator}");
            metadata.extend_from_slice(header.as_bytes());
            framed.extend_from_slice(header.as_bytes());
        }
    }

    let storages = if mixed { &["mixed"][..] } else { &["loose", "packed"][..] };
    for &storage in storages {
        if storage == "packed" {
            git(&["repack", "-ad"]);
        }
        for object in [&blob, &empty, &tree, &commit, &tag] {
            let (prefix, suffix) = object.split_at(2);
            let loose_file = primary.join(".git/objects").join(prefix).join(suffix);
            assert_eq!(loose_file.is_file(), storage == "loose");
        }
        let before = ref_inventory_snapshot(&scope);
        let run = |exe: &Path, args: &[&str], input: &[u8]| {
            let mut child = command(exe, &primary, &scope, args)
                .stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped())
                .spawn().unwrap();
            child.stdin.take().unwrap().write_all(input).unwrap();
            let result = child.wait_with_output().unwrap();
            assert_eq!(ref_inventory_snapshot(&scope), before);
            result
        };
        let nul_cases = [(&["cat-file", "--batch", "-Z"][..], &framed)];
        let lf_cases = [(&["cat-file", "--batch"][..], &framed), (&["cat-file", "--batch-check"][..], &metadata)];
        let command_args = if command_nul {
            &["cat-file", "--batch-command", "-Z"][..]
        } else {
            &["cat-file", "--batch-command"][..]
        };
        let command_cases = [(command_args, &framed)];
        let cases = if command_mode { &command_cases[..] } else if nul { &nul_cases[..] } else { &lf_cases[..] };
        for &(args, expected) in cases {
            for exe in [stock, native] {
                let result = run(exe, args, requests.as_bytes());
                assert_eq!(result.status.code(), Some(0), "{format} {storage} {args:?}: {result:?}");
                assert!(result.stderr.is_empty(), "{format} {storage} {args:?}: {result:?}");
                assert_eq!(result.stdout, *expected, "{format} {storage} {args:?}: exact bytes");
            }
        }
        if command_nul {
            for exe in [stock, native] {
                let result = run(exe, command_args, b"");
                assert_eq!(result.status.code(), Some(0), "{format}: {result:?}");
                assert!(result.stdout.is_empty() && result.stderr.is_empty(), "{format}: {result:?}");
            }
            for input in [
                format!("info {blob}\0flush\0"),
                format!("info {blob}\0contents HEAD\0"),
                format!("info {blob}\0contents {empty}"),
                format!("info {blob}\n"),
            ] {
                let result = run(native, command_args, input.as_bytes());
                assert_eq!(result.status.code(), Some(1), "{format}: {result:?}");
                assert!(result.stdout.is_empty(), "{format}: refused NUL batch wrote output");
            }
            println!("{format}: mixed NUL batch-command and empty stdin matched stock; four refusals, contents unchanged");
        } else if command_mode {
            let args = &["cat-file", "--batch-command"];
            for invalid in [format!("info {blob}\nflush\n"), format!("info {blob}\ncontents HEAD\n"),
                format!("info {blob}\ncontents {empty}")] {
                let refused = run(native, args, invalid.as_bytes());
                assert!(refused.status.code().is_some_and(|code| code != 0));
                assert!(refused.stdout.is_empty(), "{format}: refused mixed batch wrote output");
            }
            println!("{format}: mixed batch-command matched stock Git; nine rows and three refusals, contents unchanged");
        } else if nul {
            let refused = run(native, &["cat-file", "--batch", "-Z"], &requests.as_bytes()[..requests.len() - 1]);
            assert!(refused.status.code().is_some_and(|code| code != 0));
            assert!(refused.stdout.is_empty(), "{format}: unterminated batch wrote output");
            println!("{format}: mixed raw NUL batch matched stock Git; eight rows and one refusal, contents unchanged");
        } else {
            println!("{format}: {storage} --batch and --batch-check matched stock Git; seven rows each, contents unchanged");
        }
    }
}

fn recursive_tree_paths_fixture(stock: &Path, native: &Path, root: &Path, format: &str) {
    use std::process::Stdio;

    let repo = root.join(format);
    fs::create_dir_all(repo.join("docs/nested")).unwrap();
    fs::create_dir(repo.join("docs-old")).unwrap();
    for path in ["docs/intro.txt", "docs/nested/guide notes.txt", "docs-old/archive.txt"] {
        fs::write(repo.join(path), b"fixture\n").unwrap();
    }
    let git = |args: &[&str]| {
        checked(command(stock, &repo, &repo, args)
            .stdin(Stdio::null()).output().unwrap())
    };
    git(&["init", "-q", &format!("--object-format={format}")]);
    git(&["add", "--", "."]);
    let tree = String::from_utf8(git(&["write-tree"])).unwrap();
    let tree = tree.trim_end();

    let before = ref_inventory_snapshot(&repo);
    for (paths, expected) in [
        (&[][..], b"docs-old/archive.txt\ndocs/intro.txt\ndocs/nested/guide notes.txt\n".as_slice()),
        (&["--", "docs/nested", "docs", "docs/intro.txt"][..],
         b"docs/intro.txt\ndocs/nested/guide notes.txt\n".as_slice()),
        (&["--", "docs/nested/guide notes.txt"][..], b"docs/nested/guide notes.txt\n".as_slice()),
        (&["--", "doc"][..], b"".as_slice()),
    ] {
        let mut args = vec!["ls-tree", "-r", "--name-only", tree];
        args.extend_from_slice(paths);
        for exe in [stock, native] {
            let result = command(exe, &repo, &repo, &args)
                .stdin(Stdio::null()).output().unwrap();
            assert_eq!(result.status.code(), Some(0), "{format} {exe:?} {args:?}: {result:?}");
            assert!(result.stderr.is_empty(), "{format} {exe:?} {args:?}: {result:?}");
            assert_eq!(result.stdout, expected, "{format} {exe:?} {args:?}");
            assert_eq!(ref_inventory_snapshot(&repo), before, "{format} {exe:?} {args:?}");
        }
    }
    println!("{format}: four recursive LF tree path comparisons matched stock; fixture unchanged");
}

fn exact_tree_nul_fixture(
    stock: &Path, native: &Path, root: &Path, format: &str, mode: &str,
) {
    use std::{io::Write, process::Stdio};

    let scope = root.join(format);
    let primary = scope.join("primary");
    let nested = primary.join("dir");
    let bare = scope.join("bare");
    for path in [&nested, &bare] {
        fs::create_dir_all(path).unwrap();
    }
    let git = |cwd: &Path, args: &[&str]| {
        checked(command(stock, cwd, &scope, args)
            .env("GIT_AUTHOR_NAME", "Fixture")
            .env("GIT_AUTHOR_EMAIL", "fixture@example.invalid")
            .env("GIT_COMMITTER_NAME", "Fixture")
            .env("GIT_COMMITTER_EMAIL", "fixture@example.invalid")
            .output().unwrap())
    };
    let git_id = |args: &[&str]| {
        String::from_utf8(git(&primary, args)).unwrap().trim_end().to_owned()
    };
    let object_format = format!("--object-format={format}");
    git(&primary, &["init", "-q", "-b", "main", &object_format]);
    git(&bare, &["init", "-q", "--bare", &object_format]);
    let utf8_name = if matches!(mode, "--ls-tree-names-lf" | "--ls-tree-records-lf") { "caf\u{e9}.txt" } else { "caf├⌐.txt" };
    for (path, bytes) in [
        ("a space.txt", &b"regular\n"[..]),
        (utf8_name, &b"utf8\n"[..]),
        ("dir/child", &b"subtree\n"[..]),
        ("dir.txt", &b"before directory\n"[..]),
        ("executable", &b"program\n"[..]),
    ] {
        fs::write(primary.join(path), bytes).unwrap();
    }
    if mode == "--ls-tree-option-order" {
        fs::write(primary.join("--long"), b"an ordinary option-like name\n").unwrap();
    }
    if mode == "--ls-tree-directories" {
        let alpha = primary.join("alpha dir");
        fs::create_dir(&alpha).unwrap();
        fs::write(alpha.join("leaf"), b"another subtree\n").unwrap();
    }
    git(&primary, &["add", "--", "."]);
    git(&primary, &["update-index", "--chmod=+x", "--", "executable"]);
    git(&primary, &["commit", "-qm", "Fixture"]);
    git(&primary, &["tag", "-a", "fixture-tag", "-m", "Fixture tag"]);
    let tree = git_id(&["rev-parse", "HEAD^{tree}"]);
    let child = git_id(&["rev-parse", "HEAD:dir"]);
    let blob = git_id(&["rev-parse", &format!("HEAD:{utf8_name}")]);
    if mode == "--ls-tree-option-order" {
        let option_blob = git_id(&["rev-parse", "HEAD:--long"]);
        let row = format!("040000 tree {child}\tdir\0");
        let ids = format!("{child}\0");
        let long = format!("040000 tree {child}       -\tdir\0");
        let option_row = format!("100644 blob {option_blob}\t--long\n");
        let before = ref_inventory_snapshot(&scope);
        let compare = |args: &[&str], expected: &[u8]| {
            for binary in [stock, native] {
                let result = run(binary, &primary, &scope, args);
                assert_eq!(result.status.code(), Some(0), "{format}: {args:?}: {result:?}");
                assert_eq!(result.stdout, expected, "{format}: {args:?}: {result:?}");
                assert!(result.stderr.is_empty(), "{result:?}");
            }
        };
        for flags in [["-z", "-d"], ["-d", "-z"]] {
            compare(&["ls-tree", flags[0], flags[1], &tree], row.as_bytes());
        }
        for (projection, expected) in [
            ("--name-only", b"dir\0".as_slice()),
            ("--object-only", ids.as_bytes()),
            ("--long", long.as_bytes()),
            ("-l", long.as_bytes()),
        ] {
            for flags in [
                ["-d", "-z", projection], ["-d", projection, "-z"],
                ["-z", "-d", projection], ["-z", projection, "-d"],
                [projection, "-d", "-z"], [projection, "-z", "-d"],
            ] {
                compare(&["ls-tree", flags[0], flags[1], flags[2], &tree, "--", "dir", "--long"], expected);
            }
        }
        for (args, expected) in [
            (&["ls-tree", &tree, "--", "--long"][..], option_row.as_bytes()),
            (&["ls-tree", "-z", "--name-only", &tree, "--", "--long"][..], b"--long\0".as_slice()),
            (&["ls-tree", "-z", "--object-only", &tree, "--", "dir"][..], ids.as_bytes()),
            (&["ls-tree", "--name-only", "-d", &tree, "--", "dir"][..], b"dir\n".as_slice()),
        ] {
            compare(args, expected);
        }
        for args in [
            &["ls-tree", "--name-only", "--object-only", &tree][..],
            &["ls-tree", "-d", "--long", "-l", &tree][..],
            &["ls-tree", "-z", "-z", &tree][..],
            &["ls-tree", "-d", "-d", &tree][..],
            &["ls-tree", "-d", &tree, "-z"][..],
            &["ls-tree", "-z", "-d", &tree, "--"][..],
            &["ls-tree", "-z", "-d", &tree, "--", "dir/child"][..],
            &["ls-tree", "-z", "-d", "-r", &tree][..],
        ] {
            let result = run(native, &primary, &scope, args);
            assert_eq!(result.status.code(), Some(1), "{format}: {args:?}: {result:?}");
            assert!(result.stdout.is_empty(), "{format}: {args:?}: {result:?}");
        }
        assert_eq!(ref_inventory_snapshot(&scope), before);
        println!("{format}: 30 option-order stock comparisons; eight empty-output refusals; metadata unchanged");
        return;
    }
    if mode == "--ls-tree-directories" {
        let alpha = git_id(&["rev-parse", "HEAD:alpha dir"]);
        let rows = format!("040000 tree {alpha}\talpha dir\n040000 tree {child}\tdir\n");
        let nul_rows = rows.replace('\n', "\0");
        let ids = format!("{alpha}\n{child}\n");
        let nul_ids = ids.replace('\n', "\0");
        let long = format!("040000 tree {alpha}       -\talpha dir\n040000 tree {child}       -\tdir\n");
        let nul_long = long.replace('\n', "\0");

        let mut mktree = command(stock, &primary, &scope, &["mktree", "-z"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        write!(
            mktree.stdin.take().unwrap(),
            "040000 tree {alpha}\talpha dir\0\
             040000 tree {child}\tcaf\u{e9} dir\0",
        ).unwrap();
        let utf8_tree = checked(mktree.wait_with_output().unwrap());
        let utf8_tree = std::str::from_utf8(&utf8_tree).unwrap().trim_end();

        let before = ref_inventory_snapshot(&scope);
        for (args, expected) in [
            (&["ls-tree", "-d", &tree][..], rows.as_bytes()),
            (&["ls-tree", "-d", &tree, "--", "dir", "a space.txt", "alpha dir", "dir"][..], rows.as_bytes()),
            (&["ls-tree", "-d", &tree, "--", "a space.txt", "missing"][..], b"".as_slice()),
            (&["ls-tree", "-d", &child][..], b"".as_slice()),
            (&["ls-tree", "-d", "-z", &tree][..], nul_rows.as_bytes()),
            (&["ls-tree", "-d", "--name-only", &tree][..], b"alpha dir\ndir\n".as_slice()),
            (&["ls-tree", "-d", "--name-only", "-z", utf8_tree, "--", "caf\u{e9} dir"][..],
                "caf\u{e9} dir\0".as_bytes()),
            (&["ls-tree", "-d", "--object-only", &tree][..], ids.as_bytes()),
            (&["ls-tree", "-d", "--object-only", "-z", &tree][..], nul_ids.as_bytes()),
            (&["ls-tree", "-d", "--long", &tree][..], long.as_bytes()),
            (&["ls-tree", "-d", "--long", "-z", &tree][..], nul_long.as_bytes()),
            (&["ls-tree", "-d", "-l", &tree][..], long.as_bytes()),
            (&["ls-tree", "-d", "-l", "-z", &tree][..], nul_long.as_bytes()),
        ] {
            for binary in [stock, native] {
                let result = run(binary, &primary, &scope, args);
                assert_eq!(result.status.code(), Some(0), "{format}: {args:?}: {result:?}");
                assert_eq!(result.stdout, expected, "{format}: {args:?}: {result:?}");
                assert!(result.stderr.is_empty(), "{result:?}");
            }
        }
        for args in [
            &["ls-tree", "-d", utf8_tree][..],
            &["ls-tree", "-d", "--long", utf8_tree][..],
            &["ls-tree", "-d", &tree, "--"][..],
            &["ls-tree", "-d", &tree, "--", "dir/child"][..],
            &["ls-tree", "-d", "HEAD"][..],
        ] {
            let result = run(native, &primary, &scope, args);
            assert_eq!(result.status.code(), Some(1), "{format}: {args:?}: {result:?}");
            assert!(result.stdout.is_empty(), "{format}: {args:?}: {result:?}");
        }
        assert_eq!(ref_inventory_snapshot(&scope), before);
        println!("{format}: 13 directory-only stock comparisons; five empty-output refusals; metadata unchanged");
        return;
    }
    if mode == "--ls-tree-records-lf" {
        let regular = git_id(&["rev-parse", "HEAD:a space.txt"]);
        let executable = git_id(&["rev-parse", "HEAD:executable"]);
        let rows = format!("100644 blob {regular}\ta space.txt\n040000 tree {child}\tdir\n100755 blob {executable}\texecutable\n");
        let nul_rows = rows.replace('\n', "\0");
        let ids = format!("{regular}\n{child}\n{executable}\n");
        let long = format!("100644 blob {regular}       8\ta space.txt\n040000 tree {child}       -\tdir\n100755 blob {executable}       8\texecutable\n");
        let before = ref_inventory_snapshot(&scope);
        for (args, expected) in [
            (&["ls-tree", &tree, "--", "executable", "dir", "a space.txt", "dir"][..],
                rows.as_bytes()),
            (&["ls-tree", &tree, "--", "absent"][..], b"".as_slice()),
            (&["ls-tree", "-z", &tree, "--", "executable", "dir", "a space.txt"][..],
                nul_rows.as_bytes()),
            (&["ls-tree", "--name-only", &tree, "--", "executable", "dir", "a space.txt"][..],
                b"a space.txt\ndir\nexecutable\n".as_slice()),
            (&["ls-tree", "--object-only", &tree, "--", "executable", "dir", "a space.txt"][..],
                ids.as_bytes()),
            (&["ls-tree", "--long", &tree, "--", "executable", "dir", "a space.txt"][..],
                long.as_bytes()),
        ] {
            for binary in [stock, native] {
                let result = run(binary, &primary, &scope, args);
                assert_eq!(result.status.code(), Some(0), "{format}: {args:?}: {result:?}");
                assert_eq!(result.stdout, expected, "{format}: {args:?}: {result:?}");
                assert!(result.stderr.is_empty(), "{result:?}");
            }
        }
        for args in [
            &["ls-tree", &tree, "--", "a space.txt", utf8_name][..],
            &["ls-tree", &tree, "--"][..],
            &["ls-tree", &tree, "--", "dir/child"][..],
            &["ls-tree", "HEAD", "--", "dir"][..],
        ] {
            let result = run(native, &primary, &scope, args);
            assert_eq!(result.status.code(), Some(1), "{format}: {args:?}: {result:?}");
            assert!(result.stdout.is_empty(), "{format}: {args:?}: {result:?}");
        }
        assert_eq!(ref_inventory_snapshot(&scope), before);
        println!("{format}: two LF record comparisons, four neighboring projection controls, four empty-output refusals; metadata unchanged");
        return;
    }
    if mode == "--ls-tree-names-lf" {
        let before = ref_inventory_snapshot(&scope);
        for (args, expected) in [
            (&["ls-tree", "--name-only", &child][..], b"child\n".as_slice()),
            (&["ls-tree", "--name-only", &tree, "--", "dir", "a space.txt", "dir"][..],
                b"a space.txt\ndir\n".as_slice()),
            (&["ls-tree", "--name-only", &tree, "--", "dir", "dir.txt"][..],
                b"dir.txt\ndir\n".as_slice()),
            (&["ls-tree", "--name-only", &tree, "--", "absent"][..], b"".as_slice()),
            (&["ls-tree", "--name-only", "-z", &tree, "--", "dir", "caf\u{e9}.txt", "a space.txt"][..],
                "a space.txt\0caf\u{e9}.txt\0dir\0".as_bytes()),
        ] {
            for binary in [stock, native] {
                let result = run(binary, &primary, &scope, args);
                assert_eq!(result.status.code(), Some(0), "{format}: {args:?}: {result:?}");
                assert_eq!(result.stdout, expected, "{format}: {args:?}");
                assert!(result.stderr.is_empty(), "{result:?}");
            }
        }
        for args in [
            &["ls-tree", "--name-only", &tree][..],
            &["ls-tree", "--name-only", &tree, "--", "a space.txt", "caf\u{e9}.txt"][..],
            &["ls-tree", "--name-only", &child, "--"][..],
        ] {
            let result = run(native, &primary, &scope, args);
            assert_eq!(result.status.code(), Some(1), "{format}: {args:?}: {result:?}");
            assert!(result.stdout.is_empty(), "{format}: {args:?}: {result:?}");
        }
        assert_eq!(ref_inventory_snapshot(&scope), before);
        println!("{format}: four LF name comparisons, one NUL control, three empty-output refusals; metadata unchanged");
        return;
    }
    if mode == "--ls-tree-names-direct-entry" {
        let before = ref_inventory_snapshot(&scope);
        for (args, expected) in [
            (&["ls-tree", "--name-only", "-z", &tree, "--", "dir", "dir.txt", "dir"][..],
                b"dir.txt\0dir\0".as_slice()),
            (&["ls-tree", "--name-only", "-z", &tree, "--", "executable", "missing", "a space.txt"][..],
                b"a space.txt\0executable\0".as_slice()),
            (&["ls-tree", "--name-only", "-z", &tree, "--", "absent"][..], b"".as_slice()),
            (&["ls-tree", "--name-only", "-z", &child, "--", "child"][..], b"child\0".as_slice()),
        ] {
            for binary in [stock, native] {
                let result = run(binary, &primary, &scope, args);
                assert_eq!(result.status.code(), Some(0), "{format}: {args:?}: {result:?}");
                assert_eq!(result.stdout, expected, "{format}: {args:?}");
                assert!(result.stderr.is_empty(), "{result:?}");
            }
        }
        for args in [
            &["ls-tree", "--name-only", "-z", &tree, "--", "dir", "dir/child"][..],
            &["ls-tree", "--name-only", "-z", &tree, "--", "dir", "*.txt"][..],
            &["ls-tree", "--name-only", "-z", &tree, "--"][..],
        ] {
            let result = run(native, &primary, &scope, args);
            assert_eq!(result.status.code(), Some(1), "{format}: {args:?}: {result:?}");
            assert!(result.stdout.is_empty());
        }
        assert_eq!(ref_inventory_snapshot(&scope), before);
        println!("{format}: four selected NUL name comparisons; three empty-output refusals; metadata unchanged");
        return;
    }
    if mode == "--ls-tree-direct-entry" {
        let ordinary = git_id(&["rev-parse", "HEAD:a space.txt"]);
        let sibling = git_id(&["rev-parse", "HEAD:dir.txt"]);
        let exe = git_id(&["rev-parse", "HEAD:executable"]);
        let child_blob = git_id(&["rev-parse", "HEAD:dir/child"]);
        let before = ref_inventory_snapshot(&scope);
        for (cwd, args, expected) in [
            (&primary, &["ls-tree", "-z", &tree, "--", "a space.txt"][..],
                format!("100644 blob {ordinary}\ta space.txt\0")),
            (&primary, &["ls-tree", "-z", &tree, "--", "caf\u{e9}.txt"][..],
                format!("100644 blob {blob}\tcaf\u{e9}.txt\0")),
            (&primary, &["ls-tree", "-z", &tree, "--", "dir"][..],
                format!("040000 tree {child}\tdir\0")),
            (&primary, &["ls-tree", "-z", &tree, "--", "dir.txt"][..],
                format!("100644 blob {sibling}\tdir.txt\0")),
            (&primary, &["ls-tree", "-z", &tree, "--", "executable"][..],
                format!("100755 blob {exe}\texecutable\0")),
            (&primary, &["ls-tree", "-z", &tree, "--", "missing"][..], String::new()),
            (&primary, &["ls-tree", "-z", &tree, "--", "dir", "dir.txt"][..],
                format!("100644 blob {sibling}\tdir.txt\x00040000 tree {child}\tdir\0")),
            (&primary, &["ls-tree", "-z", &tree, "--", "dir.txt", "dir"][..],
                format!("100644 blob {sibling}\tdir.txt\x00040000 tree {child}\tdir\0")),
            (&primary, &["ls-tree", "-z", &tree, "--", "dir", "dir.txt", "dir"][..],
                format!("100644 blob {sibling}\tdir.txt\x00040000 tree {child}\tdir\0")),
            (&primary, &["ls-tree", "-z", &tree, "--", "missing", "caf\u{e9}.txt", "a space.txt"][..],
                format!("100644 blob {ordinary}\ta space.txt\x00100644 blob {blob}\tcaf\u{e9}.txt\0")),
            (&primary, &["ls-tree", "-z", &tree, "--", "missing", "absent"][..], String::new()),
            (&scope, &["-C", "primary", "ls-tree", "-z", &child, "--", "child"][..],
                format!("100644 blob {child_blob}\tchild\0")),
        ] {
            for binary in [stock, native] {
                let result = run(binary, cwd, &scope, args);
                assert_eq!(result.status.code(), Some(0), "{format}: {args:?}: {result:?}");
                assert_eq!(result.stdout, expected.as_bytes(), "{format}: {args:?}");
                assert!(result.stderr.is_empty(), "{result:?}");
            }
        }
        assert_eq!(ref_inventory_snapshot(&scope), before);
        println!("{format}: 12 direct-entry tree stock comparisons; metadata unchanged");
        return;
    }
    let commit = git_id(&["rev-parse", "HEAD"]);
    let tag = git_id(&["rev-parse", "fixture-tag"]);
    if mode == "--cat-file-exists" {
        let before = ref_inventory_snapshot(&scope);
        for (id, kind) in [(&blob, "blob"), (&tree, "tree"), (&commit, "commit"), (&tag, "tag")] {
            let type_line = format!("{kind}\n");
            let size = git(&primary, &["cat-file", "-s", id]);
            for (flag, expected) in [("-e", &b""[..]), ("-t", type_line.as_bytes()), ("-s", &size)] {
                for binary in [stock, native] {
                    let result = run(binary, &primary, &scope, &["cat-file", flag, id]);
                    assert_eq!(result.status.code(), Some(0), "{format}: {flag} {id}: {result:?}");
                    assert_eq!(result.stdout, expected, "{format}: {flag} {id}");
                    assert!(result.stderr.is_empty(), "{result:?}");
                }
            }
        }
        assert_eq!(ref_inventory_snapshot(&scope), before);
        println!("{format}: 4 quiet existence and 8 type/size stock comparisons; metadata unchanged");
        return;
    }
    let empty = checked(command(stock, &primary, &scope, &["mktree"])
        .stdin(Stdio::null()).output().unwrap());
    let empty = std::str::from_utf8(&empty).unwrap().trim_end();
    let gitlink = format!("160000,{commit},module");
    git(&primary, &["update-index", "--add", "--cacheinfo", &gitlink]);
    let unsupported_tree = git_id(&["write-tree"]);

    if mode == "--ls-tree-object-only" {
        let mut mktree = command(stock, &primary, &scope, &["mktree", "-z"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        write!(
            mktree.stdin.take().unwrap(),
            "100644 blob {blob}\ta.txt\0\
             100644 blob {blob}\tb.txt\0\
             040000 tree {child}\tc-dir\0"
        ).unwrap();
        let repeated = checked(mktree.wait_with_output().unwrap());
        let repeated = std::str::from_utf8(&repeated).unwrap().trim_end();
        let child_blob = git_id(&["rev-parse", "HEAD:dir/child"]);
        let before = ref_inventory_snapshot(&scope);
        let expected_ids = format!("{blob}\n{blob}\n{child}\n");
        let child_ids = format!("{child_blob}\n");
        let expected_nul = format!("{blob}\0{blob}\0{child}\0");
        let child_nul = format!("{child_blob}\0");
        for (cwd, args, output) in [
            (&primary, &["ls-tree", "--object-only", repeated][..], expected_ids.as_bytes()),
            (&primary, &["ls-tree", "--object-only", &child][..], child_ids.as_bytes()),
            (&primary, &["ls-tree", "--object-only", empty][..], b"".as_slice()),
            (&primary, &["ls-tree", "--object-only", "-z", repeated][..], expected_nul.as_bytes()),
            (&primary, &["ls-tree", "--object-only", "-z", &child][..], child_nul.as_bytes()),
            (&primary, &["ls-tree", "--object-only", "-z", empty][..], b"".as_slice()),
            (&primary, &["ls-tree", "--object-only", repeated, "--", "c-dir", "b.txt", "a.txt", "b.txt"][..], expected_ids.as_bytes()),
            (&primary, &["ls-tree", "--object-only", repeated, "--", "b.txt", "b.txt"][..], &expected_ids.as_bytes()[..blob.len() + 1]),
            (&primary, &["ls-tree", "--object-only", repeated, "--", "absent"][..], b"".as_slice()),
            (&primary, &["ls-tree", "--object-only", "-z", repeated, "--", "c-dir", "b.txt", "a.txt", "b.txt"][..], expected_nul.as_bytes()),
            (&primary, &["ls-tree", "--object-only", "-z", repeated, "--", "b.txt", "b.txt"][..], &expected_nul.as_bytes()[..blob.len() + 1]),
            (&primary, &["ls-tree", "--object-only", "-z", repeated, "--", "absent"][..], b"".as_slice()),
            (&scope, &["-C", "primary", "ls-tree", "--object-only", repeated][..], expected_ids.as_bytes()),
        ] {
            for (client, exe) in [("stock", stock), ("native", native)] {
                let result = run(exe, cwd, &scope, args);
                assert_eq!(result.status.code(), Some(0), "{format}: {client}: {args:?}: {result:?}");
                assert!(result.stderr.is_empty(), "{format}: {client}: {result:?}");
                assert_eq!(result.stdout, output, "{format}: {client}: {args:?}");
            }
        }
        for (cwd, args) in [
            (&primary, &["ls-tree", "--object-only", "HEAD^{tree}"][..]),
            (&primary, &["ls-tree", "--object-only", &tree[..12]][..]),
            (&primary, &["ls-tree", "--object-only", &commit][..]),
            (&primary, &["ls-tree", "--object-only", &blob][..]),
            (&primary, &["ls-tree", "--object-only", &unsupported_tree][..]),
            (&primary, &["ls-tree", "--object-only", &tree, "--"][..]),
            (&primary, &["ls-tree", "-r", "--object-only", &tree][..]),
            (&primary, &["ls-tree", "--object-only", "--abbrev=8", &tree][..]),
            (&primary, &["ls-tree", "--object-only", "-z", &tree[..12]][..]),
            (&primary, &["ls-tree", "--object-only", "-z", &tree, "--"][..]),
            (&primary, &["ls-tree", "--object-only", "-z", &tree, "dir"][..]),
            (&primary, &["ls-tree", "--object-only", "-z", &tree, "--", "dir", "dir/*"][..]),
            (&nested, &["ls-tree", "--object-only", &tree][..]),
        ] {
            let result = run(native, cwd, &scope, args);
            assert!(!result.status.success() && result.stdout.is_empty(), "{format}: {args:?}: {result:?}");
        }
        assert_eq!(ref_inventory_snapshot(&scope), before);
        println!("{format}: 13 LF/NUL object-only stock comparisons; 13 empty-output refusals; metadata unchanged");
        return;
    }

    // Store the quote in a valid tree without creating an invalid Windows filename.
    let mut mktree = command(stock, &primary, &scope, &["mktree", "-z"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    write!(mktree.stdin.take().unwrap(), "100644 blob {blob}\tquote\"name.txt\0").unwrap();
    let quoted_tree = checked(mktree.wait_with_output().unwrap());
    let quoted_tree = std::str::from_utf8(&quoted_tree).unwrap().trim_end();

    let before = ref_inventory_snapshot(&scope);
    let compare = |cwd: &Path, args: &[&str]| {
        let oracle = run(stock, cwd, &scope, args);
        let actual = run(native, cwd, &scope, args);
        assert_eq!(oracle.status.code(), Some(0), "{format}: {args:?}: {oracle:?}");
        assert_eq!(actual.status.code(), oracle.status.code(), "{format}: {args:?}: {actual:?}");
        assert_eq!(actual.stdout, oracle.stdout, "{format}: {args:?}");
        assert!(actual.stderr.is_empty() && oracle.stderr.is_empty(), "{actual:?} {oracle:?}");
        actual.stdout
    };
    assert_eq!(
        compare(&primary, &["ls-tree", "--name-only", "-z", quoted_tree]),
        b"quote\"name.txt\0",
    );
    let expected_names = "a space.txt\0caf├⌐.txt\0dir.txt\0dir\0executable\0".as_bytes();
    assert_eq!(compare(&primary, &["ls-tree", "--name-only", "-z", &tree]), expected_names);
    assert_eq!(compare(&primary, &["ls-tree", "--name-only", "-z", &child]), b"child\0");
    assert_eq!(compare(&primary, &["ls-tree", "--name-only", "-z", &tree, "--", "dir"]), b"dir\0");
    assert!(compare(&primary, &["ls-tree", "--name-only", "-z", empty]).is_empty());
    assert_eq!(
        compare(&scope, &["-C", "primary", "ls-tree", "--name-only", "-z", &tree]),
        expected_names,
    );
    for (cwd, args) in [
        (&primary, &["ls-tree", "--name-only", "-z", &commit][..]),
        (&primary, &["ls-tree", "--name-only", "-z", &unsupported_tree][..]),
        (&primary, &["ls-tree", "-r", "--name-only", "-z", &tree][..]),
        (&nested, &["ls-tree", "--name-only", "-z", &tree][..]),
    ] {
        let actual = run(native, cwd, &scope, args);
        assert!(!actual.status.success() && actual.stdout.is_empty(), "{format}: {args:?}: {actual:?}");
    }
    assert_eq!(ref_inventory_snapshot(&scope), before);
    println!("{format}: 6 names-only NUL stock comparisons; 4 empty-output refusals; metadata unchanged");
    if mode == "--ls-tree-names-nul" {
        return;
    }

    let listing = compare(&primary, &["ls-tree", "-z", &tree]);
    let names: Vec<_> = listing.strip_suffix(b"\0").unwrap().split(|&byte| byte == 0)
        .filter_map(|record| record.splitn(2, |&byte| byte == b'\t').nth(1))
        .collect();
    assert_eq!(names, [b"a space.txt".as_slice(), "caf├⌐.txt".as_bytes(), b"dir.txt", b"dir", b"executable"]);
    assert_eq!(
        compare(&primary, &["ls-tree", "-z", &tree, "--", "dir"]),
        format!("040000 tree {child}\tdir\0").as_bytes(),
    );
    compare(&primary, &["ls-tree", "-z", &child]);
    assert!(compare(&primary, &["ls-tree", "-z", empty]).is_empty());
    compare(&scope, &["-C", "primary", "ls-tree", "-z", &tree]);
    compare(&primary, &["ls-tree", &child]);
    assert_eq!(compare(&primary, &["ls-tree", "-z", "--name-only", &tree]), expected_names);

    let refuses = |cwd: &Path, args: &[&str]| {
        let actual = run(native, cwd, &scope, args);
        assert!(!actual.status.success() && actual.stdout.is_empty(), "{format}: {cwd:?}: {args:?}: {actual:?}");
    };
    let wrong_width = "a".repeat(if format == "sha1" { 64 } else { 40 });
    let missing = "f".repeat(tree.len());
    for operand in [&blob, &commit, &tag, "HEAD", &tree[..12], &wrong_width, &missing, &unsupported_tree] {
        refuses(&primary, &["ls-tree", "-z", operand]);
    }
    for args in [
        &["ls-tree", "-r", "-z", &tree][..],
        &["ls-tree", "-z"],
    ] {
        refuses(&primary, args);
    }
    for cwd in [&nested, &primary.join(".git"), &bare] {
        refuses(cwd, &["ls-tree", "-z", &tree]);
    }
    let overridden = command(native, &primary, &scope, &["ls-tree", "-z", &tree])
        .env("GIT_OBJECT_DIRECTORY", primary.join(".git/objects")).output().unwrap();
    assert!(!overridden.status.success() && overridden.stdout.is_empty(), "{overridden:?}");
    assert_eq!(ref_inventory_snapshot(&scope), before);
    println!("{format}: 7 exact tree stock comparisons; 14 empty-output refusals; metadata unchanged");
}

fn unborn_symbolic_head_fixture(stock: &Path, native: &Path, root: &Path, format: &str) {
    let branch = "Release/2026.12-rc_1";
    let repo = root.join(format);
    let nested = repo.join("nested");
    fs::create_dir_all(&nested).unwrap();
    let object_format = format!("--object-format={format}");
    checked(run(stock, &repo, root, &[
        "init", "-q", "--template=", "--ref-format=files", "-b", branch, &object_format,
    ]));
    let full_ref = format!("refs/heads/{branch}");
    let head = format!("ref: {full_ref}\n");
    assert_eq!(fs::read(repo.join(".git/HEAD")).unwrap(), head.as_bytes());
    assert!(!repo.join(".git").join(&full_ref).exists());
    assert!(!repo.join(".git/index").exists());

    let before = ref_inventory_snapshot(&repo);
    let full_line = format!("{full_ref}\n");
    let short_line = format!("{branch}\n");
    let queries: &[(&[&str], &[u8])] = &[
        (&["symbolic-ref", "HEAD"], full_line.as_bytes()),
        (&["symbolic-ref", "--short", "-q", "HEAD"], short_line.as_bytes()),
    ];
    for cwd in [&repo, &nested] {
        for &(args, expected) in queries {
            for exe in [stock, native] {
                let result = run(exe, cwd, root, args);
                assert_eq!(result.status.code(), Some(0), "{cwd:?}: {args:?}: {result:?}");
                assert_eq!(result.stdout, expected, "{cwd:?}: {args:?}");
                assert!(result.stderr.is_empty(), "{cwd:?}: {args:?}: {result:?}");
            }
        }
    }
    assert_eq!(ref_inventory_snapshot(&repo), before);
    println!("{format}: 4 unborn symbolic HEAD comparisons; metadata unchanged");
}

fn symbolic_head_fixture(stock: &Path, native: &Path, root: &Path, format: &str, abbrev: bool) {
    let scope = root.join(format);
    let primary = scope.join("primary checkout");
    let linked = scope.join("linked checkout");
    let unborn = scope.join("linked unborn");
    let bare = scope.join("bare");
    for directory in [&primary, &bare] {
        fs::create_dir_all(directory).unwrap();
    }
    let object_format = format!("--object-format={format}");
    let invoke = |exe: &Path, cwd: &Path, args: &[&str]| {
        command(exe, cwd, &scope, args)
            .env("TEMP", &scope)
            .env("TMP", &scope)
            .env("TMPDIR", &scope)
            .env("LC_ALL", "C")
            .env("GIT_AUTHOR_NAME", "Fixture")
            .env("GIT_AUTHOR_EMAIL", "fixture@example.invalid")
            .env("GIT_COMMITTER_NAME", "Fixture")
            .env("GIT_COMMITTER_EMAIL", "fixture@example.invalid")
            .output().unwrap()
    };
    let git = |cwd: &Path, args: &[&str]| checked(invoke(stock, cwd, args));
    let compare = |cwd: &Path, args: &[&str]| {
        let before = ref_inventory_snapshot(&scope);
        let expected = invoke(stock, cwd, args);
        let actual = invoke(native, cwd, args);
        assert_eq!(actual.status.code(), expected.status.code(), "{format}: {args:?}: {actual:?}");
        assert_eq!(actual.stdout, expected.stdout, "{format}: {args:?}");
        assert_eq!(actual.stderr, expected.stderr, "{format}: {args:?}");
        assert_eq!(ref_inventory_snapshot(&scope), before);
    };
    let forms: &[&[&str]] = if abbrev {
        &[
            &["rev-parse", "--abbrev-ref", "HEAD"],
            &["rev-parse", "--abbrev-ref=strict", "HEAD"],
            &["rev-parse", "--abbrev-ref=loose", "HEAD"],
            &["rev-parse", "--verify", "--abbrev-ref", "HEAD"],
            &["rev-parse", "--verify", "--quiet", "--abbrev-ref", "HEAD"],
            &["rev-parse", "--abbrev-ref=loose", "-q", "--verify", "HEAD"],
            &["rev-parse", "--quiet", "--abbrev-ref", "HEAD"],
            &["rev-parse", "--abbrev-ref=strict", "--verify", "HEAD"],
        ]
    } else {
        &[
            &["symbolic-ref", "HEAD"], &["symbolic-ref", "--short", "HEAD"],
            &["symbolic-ref", "-q", "HEAD"], &["symbolic-ref", "--quiet", "HEAD"],
            &["symbolic-ref", "--short", "-q", "HEAD"], &["symbolic-ref", "-q", "--short", "HEAD"],
        ]
    };
    let compare_all = |cwd: &Path| {
        for args in forms {
            compare(cwd, args);
        }
    };
    git(&primary, &["init", "-q", "-b", "topic/main", &object_format]);
    compare_all(&primary);
    fs::write(primary.join("tracked"), b"fixture\n").unwrap();
    git(&primary, &["add", "--", "tracked"]);
    git(&primary, &["commit", "-qm", "Fixture"]);
    compare_all(&primary);
    git(&primary, &["worktree", "add", "-q", "-b", "topic/linked", linked.to_str().unwrap()]);
    let nested = linked.join("nested");
    fs::create_dir(&nested).unwrap();
    compare_all(&nested);
    git(&primary, &["worktree", "add", "-q", "--orphan", "-b", "topic/unborn", unborn.to_str().unwrap()]);
    fs::write(unborn.join("uncommitted"), b"fixture\n").unwrap();
    git(&unborn, &["add", "--", "uncommitted"]);
    compare_all(&unborn);
    git(&primary, &["pack-refs", "--all", "--prune"]);
    compare_all(&linked);
    git(&linked, &["checkout", "-q", "--detach", "HEAD"]);
    compare_all(&linked);
    git(&primary, &["tag", "topic/main"]);
    if !abbrev {
        compare(&primary, forms[0]);
    }

    git(&bare, &["init", "--bare", "-q", &object_format]);
    let admin = primary.join(".git");
    let before = ref_inventory_snapshot(&scope);
    let refusals: &[(&Path, &[&str])] = if abbrev {
        &[
            (&bare, forms[0]), (&admin, forms[0]), (&primary, forms[0]),
            (&primary, &["rev-parse", "--abbrev-ref", "topic/main"]),
            (&primary, &["rev-parse", "--abbrev-ref", "HEAD~1"]),
            (&primary, &["rev-parse", "--abbrev-ref", "--end-of-options", "HEAD"]),
            (&primary, &["rev-parse", "--abbrev-ref=other", "HEAD"]),
            (&primary, &["rev-parse", "--abbrev-ref", "--abbrev-ref=loose", "HEAD"]),
        ]
    } else {
        &[
            (&bare, forms[0]), (&admin, forms[0]), (&primary, forms[4]),
            (&primary, &["symbolic-ref", "HEAD", "refs/heads/other"]),
            (&primary, &["symbolic-ref", "--delete", "HEAD"]),
            (&primary, &["symbolic-ref", "refs/heads/topic/main"]),
            (&primary, &["symbolic-ref", "HEAD", "HEAD"]),
        ]
    };
    for &(cwd, args) in refusals {
        let result = invoke(native, cwd, args);
        assert!(!result.status.success() && result.stdout.is_empty(), "{format}: {args:?}: {result:?}");
    }
    let overridden = command(native, &linked, &scope, forms[4])
        .env("GIT_DIR", &admin).output().unwrap();
    assert!(!overridden.status.success() && overridden.stdout.is_empty());
    assert_eq!(ref_inventory_snapshot(&scope), before);
    git(&primary, &["checkout", "-q", "--detach", "HEAD"]);
    compare_all(&primary);
    if abbrev {
        fs::write(unborn.join("HEAD"), b"ordinary worktree path\n").unwrap();
        let before = ref_inventory_snapshot(&scope);
        let result = invoke(native, &unborn, forms[0]);
        assert!(!result.status.success() && result.stdout.is_empty(), "{result:?}");
        assert_eq!(ref_inventory_snapshot(&scope), before);
        println!("{format}: 56 abbreviated HEAD stdout/stderr/status comparisons; 10 refusals; metadata unchanged");
    } else {
        println!("{format}: 43 symbolic HEAD stdout/stderr/status comparisons; 8 refusals; metadata unchanged");
    }
}



fn exact_ancestry_fixture(stock: &Path, native: &Path, root: &Path, format: &str) {
    let scope = root.join(format);
    let primary = scope.join("primary");
    let linked = scope.join("linked");
    let incomplete = scope.join("incomplete");
    let outside = scope.join("outside");
    let bare = scope.join("bare");
    for directory in [&primary, &incomplete, &outside, &bare] {
        fs::create_dir_all(directory).unwrap();
    }
    let object_format = format!("--object-format={format}");
    let git = |cwd: &Path, args: &[&str]| {
        checked(command(stock, cwd, &scope, args)
            .env("TEMP", &scope).env("TMP", &scope).env("TMPDIR", &scope)
            .env("GIT_AUTHOR_NAME", "Fixture").env("GIT_AUTHOR_EMAIL", "fixture@example.invalid")
            .env("GIT_COMMITTER_NAME", "Fixture").env("GIT_COMMITTER_EMAIL", "fixture@example.invalid")
            .output().unwrap())
    };
    let revision = |name: &str| {
        String::from_utf8(git(&primary, &["rev-parse", name])).unwrap().trim_end().to_owned()
    };
    for directory in [&primary, &incomplete] {
        git(directory, &["init", "-q", "-b", "main", &object_format]);
    }
    git(&bare, &["init", "-q", "--bare", &object_format]);
    // Keep every refusal within the fixture's discovery boundary.
    fs::write(outside.join(".git"), b"unsupported fixture layout\n").unwrap();
    fs::write(primary.join("tracked"), b"fixture\n").unwrap();
    git(&primary, &["add", "--", "tracked"]);
    git(&primary, &["commit", "-qm", "root"]);
    let root_id = revision("HEAD");
    let blob = revision("HEAD:tracked");
    git(&primary, &["branch", "side"]);
    git(&primary, &["commit", "--allow-empty", "-qm", "main"]);
    let main_id = revision("HEAD");
    git(&primary, &["checkout", "-q", "side"]);
    git(&primary, &["commit", "--allow-empty", "-qm", "side"]);
    let side_id = revision("HEAD");
    git(&primary, &["checkout", "-q", "main"]);
    git(&primary, &["merge", "--no-ff", "-qm", "merge", "side"]);
    let merge_id = revision("HEAD");
    git(&primary, &["worktree", "add", "-q", "--detach", linked.to_str().unwrap()]);

    for id in [&root_id, &side_id, &merge_id] {
        let filename = format!(".git/objects/{}/{}", &id[..2], &id[2..]);
        let target = incomplete.join(&filename);
        fs::create_dir_all(target.parent().unwrap()).unwrap();
        fs::copy(primary.join(filename), target).unwrap();
    }
    let compare = |cwd: &Path, older: &str, newer: &str, code| {
        let args = ["merge-base", "--is-ancestor", older, newer];
        let before = ref_inventory_snapshot(&scope);
        for exe in [stock, native] {
            let result = run(exe, cwd, &scope, &args);
            assert_eq!(result.status.code(), Some(code), "{format}: {result:?}");
            assert!(result.stdout.is_empty() && result.stderr.is_empty(), "{result:?}");
        }
        assert_eq!(ref_inventory_snapshot(&scope), before);
    };
    for (older, newer, code) in [
        (&root_id, &root_id, 0), (&root_id, &main_id, 0), (&main_id, &root_id, 1),
        (&main_id, &side_id, 1), (&side_id, &main_id, 1), (&main_id, &merge_id, 0),
        (&side_id, &merge_id, 0), (&merge_id, &side_id, 1),
    ] {
        compare(&primary, older, newer, code);
    }
    compare(&linked, &root_id, &merge_id, 0);
    compare(&linked, &side_id, &main_id, 1);

    let refuse = |cwd: &Path, args: &[&str]| {
        let before = ref_inventory_snapshot(&scope);
        let actual = run(native, cwd, &scope, args);
        assert_eq!(actual.status.code(), Some(128), "{format}: {args:?}: {actual:?}");
        assert!(actual.stdout.is_empty() && !actual.stderr.is_empty(), "{actual:?}");
        assert_eq!(ref_inventory_snapshot(&scope), before);
    };
    let absent = "0".repeat(root_id.len());
    let valid = ["merge-base", "--is-ancestor", &root_id, &merge_id];
    refuse(&bare, &valid);
    refuse(&outside, &valid);
    refuse(&primary.join(".git"), &valid);
    refuse(&incomplete, &["merge-base", "--is-ancestor", &side_id, &merge_id]);
    refuse(&incomplete, &["merge-base", "--is-ancestor", &merge_id, &merge_id]);
    for first in ["HEAD", &root_id[..8], &absent, &blob] {
        refuse(&primary, &["merge-base", "--is-ancestor", first, &merge_id]);
    }
    refuse(&primary, &["merge-base", "--all", &root_id, &merge_id]);
    fs::write(primary.join(".git/shallow"), format!("{main_id}\n")).unwrap();
    refuse(&primary, &valid);
    println!("{format}: 10 ancestry status/stream comparisons; 11 refusals; metadata unchanged");
}


fn short_history_first_parent_fixture(stock: &Path, native: &Path, root: &Path, format: &str) {
    let scope = root.join(format);
    let repo = scope.join("p");
    fs::create_dir_all(&repo).unwrap();
    let git = |minute: u8, args: &[&str]| {
        let date = format!("2026-12-07T12:{minute:02}:00Z");
        let output = checked(command(stock, &repo, &scope, args)
            .env("GIT_AUTHOR_NAME", "Fixture").env("GIT_AUTHOR_EMAIL", "fixture@example.invalid")
            .env("GIT_COMMITTER_NAME", "Fixture").env("GIT_COMMITTER_EMAIL", "fixture@example.invalid")
            .env("GIT_AUTHOR_DATE", &date).env("GIT_COMMITTER_DATE", &date)
            .env("GIT_CONFIG_GLOBAL", if cfg!(windows) { "NUL" } else { "/dev/null" })
            .stdin(std::process::Stdio::null())
            .output().unwrap());
        String::from_utf8(output).unwrap().trim_end().to_owned()
    };
    git(0, &["init", "-q", "-b", "main", &format!("--object-format={format}")]);
    fs::write(repo.join("one.txt"), b"fixture\n").unwrap();
    git(0, &["add", "--", "one.txt"]);
    let tree = git(0, &["write-tree"]);
    let base = git(0, &["commit-tree", &tree, "-m", "Root"]);
    let main = git(1, &["commit-tree", &tree, "-p", &base, "-m", "Main"]);
    let topic = git(2, &["commit-tree", &tree, "-p", &base, "-m", "Topic"]);
    let merge = git(3, &["commit-tree", &tree, "-p", &main, "-p", &topic, "-m", "Merge"]);
    git(0, &["update-ref", "refs/heads/main", &merge]);
    git(0, &["update-ref", "refs/heads/topic", &topic]);

    let before = ref_inventory_snapshot(&repo);
    let first_parent = format!("{merge}\tMerge\0{main}\tMain\0{base}\tRoot\0");
    let record = |name: &str, tool: &str, out: &std::process::Output| {
        fs::write(scope.join(format!("{name}.{tool}.stdout")), &out.stdout).unwrap();
        fs::write(scope.join(format!("{name}.{tool}.stderr")), &out.stderr).unwrap();
        fs::write(scope.join(format!("{name}.{tool}.exit")), format!("{:?}\n", out.status.code())).unwrap();
    };
    for (name, args, expected) in [
        ("default", &["log", "--format=%s", "-4"][..], b"Merge\nTopic\nMain\nRoot\n".as_slice()),
        ("bounded", &["log", "--format=%s", "-2", "--first-parent"][..], b"Merge\nMain\n".as_slice()),
        ("nul", &["log", "--format=%H%x09%s", "-4", "--first-parent", "-z", "refs/heads/main"][..], first_parent.as_bytes()),
        ("skip", &["log", "--format=%s", "--skip=1", "-2", "--first-parent"][..], b"Main\nRoot\n".as_slice()),
        ("end", &["log", "--format=%s", "--skip=3", "-1", "--first-parent"][..], b"".as_slice()),
        ("zero", &["log", "--format=%s", "-0", "--first-parent"][..], b"".as_slice()),
        ("branch", &["log", "--format=%s", "-20", "--first-parent", "refs/heads/topic"][..], b"Topic\nRoot\n".as_slice()),
    ] {
        for (tool, exe) in [("stock", stock), ("mrml", native)] {
            let out = run(exe, &repo, &scope, args);
            record(name, tool, &out);
            assert_eq!(out.status.code(), Some(0), "{format}: {tool} {args:?} {out:?}");
            assert!(out.stderr.is_empty(), "{format}: {tool} {args:?} {out:?}");
            assert_eq!(out.stdout, expected, "{format}: {tool} {args:?}");
            assert_eq!(ref_inventory_snapshot(&repo), before);
        }
    }
    for (name, args) in [
        ("duplicate", &["log", "--format=%s", "-2", "--first-parent", "--first-parent"][..]),
        ("duplicate-count", &["log", "--format=%s", "-2", "--first-parent", "-3"][..]),
        ("cap", &["log", "--format=%s", "-21", "--first-parent"][..]),
        ("skip-cap", &["log", "--format=%s", "--skip=20", "-1", "--first-parent"][..]),
        ("expression", &["log", "--format=%s", "-2", "--first-parent", "HEAD~1"][..]),
    ] {
        let out = run(native, &repo, &scope, args);
        record(name, "mrml", &out);
        assert_eq!(out.status.code(), Some(1), "{format}: {args:?} {out:?}");
        assert!(out.stdout.is_empty());
        assert!(!out.stderr.is_empty());
        assert_eq!(ref_inventory_snapshot(&repo), before);
    }
    println!("{format}: seven first-parent profile comparisons and five empty-output refusals; fixture unchanged");
}

fn short_history_count_fixture(stock: &Path, native: &Path, root: &Path, format: &str, mode: &str) {
    let scope = root.join(format);
    let repo = scope.join("p");
    fs::create_dir_all(&repo).unwrap();
    let git = |args: &[&str]| {
        checked(command(stock, &repo, &scope, args)
            .env("GIT_AUTHOR_NAME", "Fixture").env("GIT_AUTHOR_EMAIL", "fixture@example.invalid")
            .env("GIT_COMMITTER_NAME", "Fixture").env("GIT_COMMITTER_EMAIL", "fixture@example.invalid")
            .env("GIT_CONFIG_GLOBAL", if cfg!(windows) { "NUL" } else { "/dev/null" })
            .stdin(std::process::Stdio::null())
            .output().unwrap())
    };
    let id = |args: &[&str]| String::from_utf8(git(args)).unwrap().trim_end().to_owned();
    git(&["init", "-q", "-b", "main", &format!("--object-format={format}")]);
    fs::write(repo.join("one.txt"), b"first\n").unwrap();
    git(&["add", "--", "one.txt"]);
    let first_tree = id(&["write-tree"]);
    let first = id(&["commit-tree", &first_tree, "-m", "First path"]);
    let empty = id(&["commit-tree", &first_tree, "-p", &first, "-m", "Empty commit"]);
    fs::write(repo.join("two.txt"), b"last\n").unwrap();
    git(&["add", "--", "two.txt"]);
    let last_tree = id(&["write-tree"]);
    let last = id(&["commit-tree", &last_tree, "-p", &empty, "-m", "Second path"]);
    git(&["update-ref", "refs/heads/main", &last]);

    let before = ref_inventory_snapshot(&scope);
    let framed = format!("{last}\tSecond path\0{empty}\tEmpty commit\0{first}\tFirst path\0");
    if mode == "--short-history-skip-after" {
        let skipped = format!("{empty}\tEmpty commit\0{first}\tFirst path\0");
        for (args, expected) in [
            (&["log", "--format=%s", "-2", "--skip=1"][..], b"Empty commit\nFirst path\n".as_slice()),
            (&["log", "--format=%H%x09%s", "-2", "--skip", "1", "-z", "refs/heads/main"][..], skipped.as_bytes()),
            (&["log", "--format=%s", "-0", "--skip=1", "-z"][..], b"".as_slice()),
            (&["log", "--format=%s", "-2", "--skip=3"][..], b"".as_slice()),
            (&["log", "--format=%s", "-2", "--skip", "2"][..], b"First path\n".as_slice()),
        ] {
            for exe in [stock, native] {
                let out = run(exe, &repo, &scope, args);
                assert_eq!(out.status.code(), Some(0), "{format}: {exe:?} {args:?} {out:?}");
                assert!(out.stderr.is_empty(), "{format}: {exe:?} {args:?} {out:?}");
                assert_eq!(out.stdout, expected, "{format}: {exe:?} {args:?}");
                assert_eq!(ref_inventory_snapshot(&scope), before);
            }
        }
        for args in [
            &["log", "--format=%s", "-2", "--skip"][..],
            &["log", "--format=%s", "-2", "--skip="][..],
            &["log", "--format=%s", "-2", "--skip", "-1"][..],
            &["log", "--format=%s", "-2", "--skip=999999999999999999999999999999"][..],
            &["log", "--format=%s", "-2", "--skip=19"][..],
            &["log", "--format=%s", "--skip=1", "-2", "--skip", "1"][..],
            &["log", "--format=%s", "-2", "--skip=1", "--skip=1"][..],
            &["log", "--format=%s", "-2", "--skip=1", "-n1"][..],
        ] {
            let out = run(native, &repo, &scope, args);
            assert_eq!(out.status.code(), Some(1), "{format}: {args:?} {out:?}");
            assert!(out.stdout.is_empty());
            assert_eq!(ref_inventory_snapshot(&scope), before);
        }
        println!("{format}: five count-before-skip comparisons and eight empty-output refusals; fixture unchanged");
        return;
    }
    if mode == "--short-history-skip" {
        let skipped = format!("{empty}\tEmpty commit\0{first}\tFirst path\0");
        for (args, expected) in [
            (&["log", "--format=%s", "--skip=1", "-2"][..], b"Empty commit\nFirst path\n".as_slice()),
            (&["log", "--format=%H%x09%s", "--skip", "1", "-2", "-z", "refs/heads/main"][..], skipped.as_bytes()),
            (&["log", "--format=%s", "--skip=3", "-2"][..], b"".as_slice()),
            (&["log", "--format=%s", "--skip=20", "-0"][..], b"".as_slice()),
        ] {
            for exe in [stock, native] {
                let out = run(exe, &repo, &scope, args);
                assert_eq!(out.status.code(), Some(0), "{format}: {exe:?} {args:?} {out:?}");
                assert!(out.stderr.is_empty(), "{format}: {exe:?} {args:?} {out:?}");
                assert_eq!(out.stdout, expected, "{format}: {exe:?} {args:?}");
                assert_eq!(ref_inventory_snapshot(&scope), before);
            }
        }
        for args in [
            &["log", "--format=%s", "--skip=", "-2"][..],
            &["log", "--format=%s", "--skip=-1", "-2"][..],
            &["log", "--format=%s", "--skip=999999999999999999999999999999", "-2"][..],
            &["log", "--format=%s", "--skip=19", "-2"][..],
            &["log", "--format=%s", "--skip=1", "--skip", "1", "-2"][..],
            &["log", "--format=%s", "--skip=1", "-2", "--skip=1"][..],
            &["log", "--format=%s", "--skip=1", "-2", "-n1"][..],
        ] {
            let out = run(native, &repo, &scope, args);
            assert_eq!(out.status.code(), Some(1), "{format}: {args:?} {out:?}");
            assert!(out.stdout.is_empty());
            assert_eq!(ref_inventory_snapshot(&scope), before);
        }
        println!("{format}: four skip comparisons and seven empty-output refusals; fixture unchanged");
        return;
    }
    if mode == "--short-history-numeric" {
        for (args, expected) in [
            (&["log", "--format=%s", "-3"][..], b"Second path\nEmpty commit\nFirst path\n".as_slice()),
            (&["log", "--format=%H%x09%s", "-20", "-z", "refs/heads/main"][..], framed.as_bytes()),
            (&["log", "--format=%s", "-0"][..], b"".as_slice()),
        ] {
            for exe in [stock, native] {
                let out = run(exe, &repo, &scope, args);
                assert_eq!(out.status.code(), Some(0), "{format}: {exe:?} {args:?} {out:?}");
                assert!(out.stderr.is_empty());
                assert_eq!(out.stdout, expected, "{format}: {exe:?} {args:?}");
                assert_eq!(ref_inventory_snapshot(&scope), before);
            }
        }
        for args in [
            &["log", "--format=%s", "-21"][..],
            &["log", "--format=%s", "-999999999999999999999999999999"][..],
            &["log", "--format=%s", "-2", "-1"][..],
            &["log", "--format=%s", "-2", "--max-count=1"][..],
            &["log", "--format=%s", "--max-count", "2", "-1"][..],
            &["log", "--format=%s", "-"][..],
            &["log", "--format=%s", "-2z"][..],
        ] {
            let out = run(native, &repo, &scope, args);
            assert_eq!(out.status.code(), Some(1), "{format}: {args:?} {out:?}");
            assert!(out.stdout.is_empty(), "{format}: {args:?} {out:?}");
            assert_eq!(ref_inventory_snapshot(&scope), before);
        }
        println!("{format}: three numeric count matches and seven empty-output refusals; fixture unchanged");
        return;
    }
    if mode == "--short-history-long-n" {
        let all = b"Second path\nEmpty commit\nFirst path\n";
        for (args, expected) in [
            (&["log", "--format=%s", "--max-count", "2"][..], b"Second path\nEmpty commit\n".as_slice()),
            (&["log", "--format=%H%x09%s", "--max-count", "20", "-z", "refs/heads/main"][..], framed.as_bytes()),
            (&["log", "--format=%s", "--max-count", "0"][..], b"".as_slice()),
        ] {
            for exe in [stock, native] {
                let out = run(exe, &repo, &scope, args);
                assert_eq!(out.status.code(), Some(0), "{format}: {exe:?} {args:?} {out:?}");
                assert!(out.stderr.is_empty(), "{format}: {exe:?} {args:?} {out:?}");
                assert_eq!(out.stdout, expected, "{format}: {exe:?} {args:?}");
                assert_eq!(ref_inventory_snapshot(&scope), before);
            }
        }
        for (args, stock_expected) in [
            (&["log", "--format=%s", "-z", "--max-count", "1"][..], b"Second path\0".as_slice()),
            (&["log", "--format=%s", "--max-count", "21"][..], all.as_slice()),
            (&["log", "--format=%s", "--max-count", "1", "--max-count", "2"][..], b"Second path\nEmpty commit\n".as_slice()),
            (&["log", "--format=%s", "--max-count", "2", "-n1"][..], b"Second path\n".as_slice()),
            (&["log", "--format=%s", "-n", "2", "--max-count", "0"][..], b"".as_slice()),
        ] {
            let oracle = run(stock, &repo, &scope, args);
            assert_eq!(oracle.status.code(), Some(0), "{format}: {args:?} {oracle:?}");
            assert!(oracle.stderr.is_empty());
            assert_eq!(oracle.stdout, stock_expected);
            let out = run(native, &repo, &scope, args);
            assert_eq!(out.status.code(), Some(1), "{format}: {args:?} {out:?}");
            assert!(out.stdout.is_empty(), "{format}: {args:?} {out:?}");
            assert_eq!(ref_inventory_snapshot(&scope), before);
        }
        let args = ["log", "--format=%s", "--max-count"];
        for exe in [stock, native] {
            let out = run(exe, &repo, &scope, &args);
            assert!(!out.status.success() && out.stdout.is_empty(), "{format}: {exe:?} {out:?}");
            assert_eq!(ref_inventory_snapshot(&scope), before);
        }
        println!("{format}: three spaced long-count matches and six empty-output refusals; fixture unchanged");
        return;
    }
    if mode == "--short-history-compact-n" {
        let all = b"Second path\nEmpty commit\nFirst path\n";
        for (args, expected) in [
            (&["log", "--format=%s", "-n3"][..], all.as_slice()),
            (&["log", "--format=%H%x09%s", "-n20", "-z", "refs/heads/main"][..], framed.as_bytes()),
            (&["log", "--format=%s", "-n0"][..], b"".as_slice()),
        ] {
            for exe in [stock, native] {
                let out = run(exe, &repo, &scope, args);
                assert_eq!(out.status.code(), Some(0), "{format}: {exe:?} {args:?} {out:?}");
                assert!(out.stderr.is_empty(), "{format}: {exe:?} {args:?} {out:?}");
                assert_eq!(out.stdout, expected, "{format}: {exe:?} {args:?}");
                assert_eq!(ref_inventory_snapshot(&scope), before);
            }
        }
        for (args, stock_expected) in [
            (&["log", "--format=%s", "--max-count=1", "--max-count=2"][..], b"Second path\nEmpty commit\n".as_slice()),
            (&["log", "--format=%s", "--max-count=2", "--max-count=0"][..], b"".as_slice()),
            (&["log", "--format=%s", "-n3", "--max-count=1"][..], b"Second path\n".as_slice()),
        ] {
            let oracle = run(stock, &repo, &scope, args);
            assert_eq!(oracle.status.code(), Some(0), "{format}: {args:?} {oracle:?}");
            assert!(oracle.stderr.is_empty());
            assert_eq!(oracle.stdout, stock_expected);
            let out = run(native, &repo, &scope, args);
            assert_eq!(out.status.code(), Some(1), "{format}: {args:?} {out:?}");
            assert!(out.stdout.is_empty(), "{format}: {args:?} {out:?}");
            assert_eq!(ref_inventory_snapshot(&scope), before);
        }
        let out = run(native, &repo, &scope, &["log", "--format=%s", "-n21"]);
        assert_eq!(out.status.code(), Some(1), "{format}: {out:?}");
        assert!(out.stdout.is_empty());
        assert_eq!(ref_inventory_snapshot(&scope), before);
        println!("{format}: three compact count matches and four empty-output refusals; fixture unchanged");
        return;
    }

    for (args, expected) in [
        (&["log", "--format=%s", "-n", "2"][..], b"Second path\nEmpty commit\n".as_slice()),
        (&["log", "--format=%H%x09%s", "-n", "3", "-z", "refs/heads/main"][..], framed.as_bytes()),
        (&["log", "--format=%s", "-n", "0", "-z"][..], b"".as_slice()),
        (&["log", "--format=%s", "--max-count=2"][..], b"Second path\nEmpty commit\n".as_slice()),
    ] {
        for exe in [stock, native] {
            let out = run(exe, &repo, &scope, args);
            assert_eq!(out.status.code(), Some(0), "{format}: {exe:?} {args:?} {out:?}");
            assert!(out.stderr.is_empty(), "{format}: {exe:?} {args:?} {out:?}");
            assert_eq!(out.stdout, expected, "{format}: {exe:?} {args:?}");
            assert_eq!(ref_inventory_snapshot(&scope), before);
        }
    }
    for args in [&["log", "--format=%s", "-n"][..], &["log", "--format=%s", "-n", "21"][..]] {
        let out = run(native, &repo, &scope, args);
        assert!(!out.status.success() && out.stdout.is_empty(), "{format}: {args:?} {out:?}");
        assert_eq!(ref_inventory_snapshot(&scope), before);
    }
    println!("{format}: four short log comparisons and two empty-output refusals; fixture unchanged");
}

fn short_history_fixture(stock: &Path, native: &Path, root: &Path, format: &str, framing: bool) {
    let scope = root.join(format);
    let primary = scope.join("p");
    let linked = scope.join("l");
    fs::create_dir_all(&primary).unwrap();
    let git = |args: &[&str]| {
        checked(command(stock, &primary, &scope, args)
            .env("GIT_AUTHOR_NAME", "Fixture").env("GIT_AUTHOR_EMAIL", "fixture@example.invalid")
            .env("GIT_COMMITTER_NAME", "Fixture").env("GIT_COMMITTER_EMAIL", "fixture@example.invalid")
            .env("GIT_CONFIG_GLOBAL", if cfg!(windows) { "NUL" } else { "/dev/null" })
            .stdin(std::process::Stdio::null())
            .output().unwrap())
    };
    git(&["init", "-q", "-b", "main", &format!("--object-format={format}")]);
    git(&["-c", "commit.gpgSign=false", "commit", "--allow-empty", "-qm", "root"]);
    git(&["worktree", "add", "-q", "--detach", linked.to_str().unwrap()]);
    git(&["-c", "commit.gpgSign=false", "commit", "--allow-empty", "-qm", "subject café\ncontinuation\n\nbody"]);
    let before = ref_inventory_snapshot(&scope);
    if framing {
        let head = |cwd| {
            String::from_utf8(checked(run(stock, cwd, &scope, &["rev-parse", "HEAD"])))
                .unwrap().trim_end().to_owned()
        };
        let main = head(&primary);
        let root = head(&linked);
        let both = format!("{main}\tsubject café continuation\n{root}\troot\n");
        let branch = format!("{main}\tsubject café continuation\0");
        for (cwd, args, expected) in [
            (&primary, &["log", "--format=%H%x09%s", "--max-count=2"][..], both.as_bytes()),
            (&linked, &["log", "--format=%H%x09%s", "--max-count=1", "-z", "refs/heads/main"][..], branch.as_bytes()),
            (&primary, &["log", "--format=%s", "--max-count=2", "-z"][..], "subject café continuation\0root\0".as_bytes()),
            (&linked, &["log", "--format=%H%x09%s", "--max-count=0", "-z"][..], &[][..]),
        ] {
            for exe in [stock, native] {
                let out = run(exe, cwd, &scope, args);
                assert!(out.status.success() && out.stderr.is_empty(), "{format}: {args:?} {out:?}");
                assert_eq!(out.stdout, expected, "{format}: {args:?}");
            }
            assert_eq!(ref_inventory_snapshot(&scope), before);
        }
        let args = ["log", "--format=%H%x09%s", "--max-count=1", "-z", "refs/tags/unhandled"];
        let out = run(native, &linked, &scope, &args);
        assert!(!out.status.success() && out.stdout.is_empty(), "{format}: {out:?}");
        assert_eq!(ref_inventory_snapshot(&scope), before);
        println!("{format}: 4 short log framing comparisons and 1 refusal; fixture unchanged");
        return;
    }
    for (cwd, args, expected) in [
        (&primary, &["log", "--format=%s", "--max-count=2"][..], "subject café continuation\nroot\n"),
        (&linked, &["log", "--format=%s", "--max-count=1"][..], "root\n"),
        (&linked, &["log", "--format=%s", "--max-count=1", "refs/heads/main"][..], "subject café continuation\n"),
        (&primary, &["log", "--format=%s", "--max-count=0"][..], ""),
    ] {
        for exe in [stock, native] {
            let out = run(exe, cwd, &scope, args);
            assert!(out.status.success() && out.stderr.is_empty(), "{format}: {args:?} {out:?}");
            assert_eq!(out.stdout, expected.as_bytes());
        }
        assert_eq!(ref_inventory_snapshot(&scope), before);
    }
    for args in [
        &["log", "--format=%s", "--max-count=21"][..],
        &["log", "--format=%s", "--max-count=1", "main"][..],
        &["log", "--format=%s", "--max-count=1", "refs/heads/missing"][..],
        &["log", "--format=%B", "--max-count=1"][..],
    ] {
        let out = run(native, &linked, &scope, args);
        assert!(!out.status.success() && out.stdout.is_empty(), "{format}: {args:?} {out:?}");
        assert_eq!(ref_inventory_snapshot(&scope), before);
    }
    println!("{format}: 4 subject-only log comparisons and 4 refusals; fixture unchanged");
}

fn limited_history_count_fixture(stock: &Path, native: &Path, root: &Path, format: &str, mode: &str) {
    let scope = root.join(format);
    let primary = scope.join("primary");
    let linked = scope.join("linked");
    let incomplete = scope.join("incomplete");
    for directory in [&primary, &incomplete] {
        fs::create_dir_all(directory).unwrap();
    }
    let object_format = format!("--object-format={format}");
    let git = |cwd: &Path, args: &[&str]| {
        checked(command(stock, cwd, &scope, args)
            .env("TEMP", &scope).env("TMP", &scope).env("TMPDIR", &scope)
            .env("GIT_AUTHOR_NAME", "Fixture").env("GIT_AUTHOR_EMAIL", "fixture@example.invalid")
            .env("GIT_COMMITTER_NAME", "Fixture").env("GIT_COMMITTER_EMAIL", "fixture@example.invalid")
            .output().unwrap())
    };
    let head = || String::from_utf8(git(&primary, &["rev-parse", "HEAD"]))
        .unwrap().trim_end().to_owned();
    for directory in [&primary, &incomplete] {
        git(directory, &["init", "-q", "-b", "main", &object_format]);
    }
    git(&primary, &["commit", "--allow-empty", "-qm", "root"]);
    let initial = head();
    git(&primary, &["branch", "side"]);
    git(&primary, &["commit", "--allow-empty", "-qm", "main"]);
    let linear = head();
    git(&primary, &["checkout", "-q", "side"]);
    git(&primary, &["commit", "--allow-empty", "-qm", "side"]);
    git(&primary, &["checkout", "-q", "main"]);
    git(&primary, &["merge", "--no-ff", "-qm", "merge", "side"]);
    let merged = head();
    git(&primary, &["worktree", "add", "-q", "--detach", linked.to_str().unwrap()]);

    let filename = format!(".git/objects/{}/{}", &merged[..2], &merged[2..]);
    let target = incomplete.join(&filename);
    fs::create_dir_all(target.parent().unwrap()).unwrap();
    fs::copy(primary.join(filename), target).unwrap();

    if mode == "--first-parent-history-list" {
        let before = ref_inventory_snapshot(&scope);
        let all = format!("{merged}\n{linear}\n{initial}\n");
        let two = format!("{merged}\n{linear}\n");
        for (cwd, flags, expected) in [
            (&primary, ["--first-parent", "--max-count=9"], all.as_bytes()),
            (&linked, ["--max-count=2", "--first-parent"], two.as_bytes()),
            (&primary, ["--first-parent", "--max-count=0"], &[][..]),
        ] {
            let args = ["rev-list", flags[0], flags[1], &merged];
            for exe in [stock, native] {
                let out = run(exe, cwd, &scope, &args);
                assert!(out.status.success() && out.stderr.is_empty(), "{format}: {out:?}");
                assert_eq!(out.stdout, expected, "{format}: {args:?}");
            }
        }
        for (cwd, cap, rev) in [
            (&primary, "--max-count=1001", merged.as_str()),
            (&primary, "--max-count=2", "HEAD"),
            (&incomplete, "--max-count=0", merged.as_str()),
        ] {
            let out = run(native, cwd, &scope, &["rev-list", "--first-parent", cap, rev]);
            assert!(!out.status.success() && out.stdout.is_empty(), "{format}: {out:?}");
        }
        assert_eq!(ref_inventory_snapshot(&scope), before);
        println!("{format}: 3 first-parent list comparisons; 3 empty-output refusals; fixture unchanged");
        return;
    }
    if mode == "--first-parent-history-count" {
        let before = ref_inventory_snapshot(&scope);
        for (cwd, id, flags, expected) in [
            (&primary, &initial, &["--count", "--first-parent"][..], "1\n"),
            (&primary, &linear, &["--first-parent", "--count"][..], "2\n"),
            (&linked, &merged, &["--count", "--first-parent"][..], "3\n"),
            (&linked, &merged, &["--count", "--first-parent", "--max-count=2"][..], "2\n"),
            (&primary, &merged, &["--first-parent", "--count", "--max-count=9"][..], "3\n"),
            (&primary, &merged, &["--count", "--first-parent", "--max-count=0"][..], "0\n"),
        ] {
            let mut args = vec!["rev-list"];
            args.extend_from_slice(flags);
            args.push(id);
            for exe in [stock, native] {
                let out = run(exe, cwd, &scope, &args);
                assert!(out.status.success() && out.stderr.is_empty(), "{format}: {out:?}");
                assert_eq!(out.stdout, expected.as_bytes(), "{format}: {args:?}");
            }
        }
        for (cwd, args) in [
            (&primary, &["rev-list", "--count", "--first-parent", "HEAD"][..]),
            (&primary, &["rev-list", "--count", "--first-parent", "--max-count=1000001", &merged][..]),
            (&incomplete, &["rev-list", "--count", "--first-parent", "--max-count=0", &merged][..]),
        ] {
            let out = run(native, cwd, &scope, args);
            assert!(!out.status.success() && out.stdout.is_empty(), "{format}: {out:?}");
        }
        assert_eq!(ref_inventory_snapshot(&scope), before);
        fs::write(primary.join(".git/shallow"), format!("{linear}\n")).unwrap();
        let before = ref_inventory_snapshot(&scope);
        let out = run(native, &linked, &scope, &["rev-list", "--count", "--first-parent", &merged]);
        assert!(!out.status.success() && out.stdout.is_empty(), "{format}: {out:?}");
        assert_eq!(ref_inventory_snapshot(&scope), before);
        println!("{format}: 6 first-parent count comparisons; 4 empty-output refusals; fixture unchanged");
        return;
    }
    for (cwd, id, limit, expected) in [
        (&primary, &initial, "0", "0\n"),
        (&primary, &initial, "8", "1\n"),
        (&primary, &linear, "1", "1\n"),
        (&primary, &linear, "2", "2\n"),
        (&primary, &merged, "2", "2\n"),
        (&primary, &merged, "9", "4\n"),
        (&linked, &merged, "3", "3\n"),
        (&linked, &merged, "4", "4\n"),
    ] {
        let option = format!("--max-count={limit}");
        let args = if cwd == &linked {
            ["rev-list", option.as_str(), "--count", id.as_str()]
        } else {
            ["rev-list", "--count", option.as_str(), id.as_str()]
        };
        let before = ref_inventory_snapshot(&scope);
        for exe in [stock, native] {
            let actual = run(exe, cwd, &scope, &args);
            assert_eq!(actual.status.code(), Some(0), "{format}: {actual:?}");
            assert_eq!(actual.stdout, expected.as_bytes());
            assert!(actual.stderr.is_empty(), "{actual:?}");
        }
        assert_eq!(ref_inventory_snapshot(&scope), before);
    }
    let refuse = |cwd: &Path, limit: &str, rev: &str| {
        let before = ref_inventory_snapshot(&scope);
        let actual = run(native, cwd, &scope, &["rev-list", "--count", limit, rev]);
        assert!(!actual.status.success() && actual.stdout.is_empty() && !actual.stderr.is_empty(), "{actual:?}");
        assert_eq!(ref_inventory_snapshot(&scope), before);
    };
    for limit in ["--max-count=", "--max-count=-1", "--max-count=1000001"] {
        refuse(&primary, limit, &merged);
    }
    for rev in ["HEAD", &merged[..8], &"0".repeat(merged.len())] {
        refuse(&primary, "--max-count=2", rev);
    }
    refuse(&incomplete, "--max-count=0", &merged);
    refuse(&primary.join(".git"), "--max-count=2", &merged);
    fs::write(primary.join(".git/shallow"), format!("{linear}\n")).unwrap();
    refuse(&primary, "--max-count=2", &merged);
    println!("{format}: 8 capped history count comparisons; 9 refusals; metadata unchanged");
}


fn exact_merge_base_fixture(stock: &Path, native: &Path, root: &Path, format: &str) {
    let scope = root.join(format);
    let primary = scope.join("primary");
    let linked = scope.join("linked");
    let incomplete = scope.join("incomplete");
    for directory in [&primary, &incomplete] {
        fs::create_dir_all(directory).unwrap();
    }
    let git = |cwd: &Path, args: &[&str]| {
        checked(command(stock, cwd, &scope, args)
            .env("TEMP", &scope).env("TMP", &scope).env("TMPDIR", &scope)
            .env("GIT_AUTHOR_NAME", "Fixture").env("GIT_AUTHOR_EMAIL", "fixture@example.invalid")
            .env("GIT_COMMITTER_NAME", "Fixture").env("GIT_COMMITTER_EMAIL", "fixture@example.invalid")
            .output().unwrap())
    };
    let output_id = |bytes| String::from_utf8(bytes).unwrap().trim_end().to_owned();
    let object_format = format!("--object-format={format}");
    for directory in [&primary, &incomplete] {
        git(directory, &["init", "-q", "-b", "main", &object_format]);
    }
    fs::write(primary.join("tracked"), b"fixture\n").unwrap();
    git(&primary, &["add", "--", "tracked"]);
    git(&primary, &["commit", "-qm", "root"]);
    let root_id = output_id(git(&primary, &["rev-parse", "HEAD"]));
    let tree = output_id(git(&primary, &["rev-parse", "HEAD^{tree}"]));
    let blob = output_id(git(&primary, &["rev-parse", "HEAD:tracked"]));
    let make = |message, parents: &[&str]| {
        let mut args = vec!["-c", "core.compression=0", "commit-tree", &tree, "-m", message];
        for parent in parents {
            args.extend(["-p", parent]);
        }
        output_id(git(&primary, &args))
    };
    let left = make("left", &[&root_id]);
    let right = make("right", &[&root_id]);
    let merge = make("merge", &[&left, &right]);
    let criss_cross = make("cross", &[&right, &left]);
    let after = make("after merge", &[&merge]);
    let unrelated = make("unrelated root", &[]);
    git(&primary, &["worktree", "add", "-q", "--detach", linked.to_str().unwrap()]);

    for id in [&root_id, &left, &merge] {
        let object = format!(".git/objects/{}/{}", &id[..2], &id[2..]);
        let target = incomplete.join(&object);
        fs::create_dir_all(target.parent().unwrap()).unwrap();
        fs::copy(primary.join(object), target).unwrap();
    }
    let message = scope.join("long-message");
    fs::write(&message, vec![b'x'; 11 * 1024 * 1024]).unwrap();
    let big_parent = output_id(git(&primary, &[
        "commit-tree", &tree, "-p", &root_id, "-F", message.to_str().unwrap(),
    ]));
    let big_tip = output_id(git(&primary, &[
        "commit-tree", &tree, "-p", &big_parent, "-F", message.to_str().unwrap(),
    ]));

    let before = ref_inventory_snapshot(&scope);
    let compare = |cwd: &Path, a: &str, b: &str, base: Option<&str>| {
        let args = ["merge-base", a, b];
        let oracle = run(stock, cwd, &scope, &args);
        let actual = run(native, cwd, &scope, &args);
        let expected = base.map_or_else(Vec::new, |id| format!("{id}\n").into_bytes());
        assert_eq!(oracle.status.code(), Some(if base.is_some() { 0 } else { 1 }), "{oracle:?}");
        assert_eq!(oracle.stdout, expected, "{format}: {args:?}");
        assert!(oracle.stderr.is_empty(), "{oracle:?}");
        assert_eq!(actual.status.code(), oracle.status.code(), "{format}: {args:?}: {actual:?}");
        assert_eq!(actual.stdout, oracle.stdout, "{format}: {args:?}");
        assert!(actual.stderr.is_empty(), "{actual:?}");
    };
    for (a, b, base) in [
        (&root_id, &root_id, Some(root_id.as_str())),
        (&root_id, &left, Some(root_id.as_str())),
        (&left, &root_id, Some(root_id.as_str())),
        (&left, &right, Some(root_id.as_str())),
        (&right, &left, Some(root_id.as_str())),
        (&left, &merge, Some(left.as_str())),
        (&after, &merge, Some(merge.as_str())),
        (&after, &right, Some(right.as_str())),
        (&left, &unrelated, None),
        (&unrelated, &left, None),
        (&big_tip, &root_id, Some(root_id.as_str())),
    ] {
        compare(&primary, a, b, base);
    }
    compare(&linked, &after, &right, Some(&right));

    let refuse = |cwd: &Path, args: &[&str], reason: &str| {
        let actual = run(native, cwd, &scope, args);
        assert_eq!(actual.status.code(), Some(128), "{format}: {args:?}: {actual:?}");
        assert!(actual.stdout.is_empty() && !actual.stderr.is_empty(), "{actual:?}");
        assert!(String::from_utf8_lossy(&actual.stderr).contains(reason), "{format}: {args:?}: expected {reason:?}: {actual:?}");
    };
    let both = run(stock, &primary, &scope, &["merge-base", "--all", &merge, &criss_cross]);
    assert!(both.status.success() && both.stderr.is_empty(), "{both:?}");
    let text = String::from_utf8(both.stdout).unwrap();
    assert_eq!(text.lines().collect::<std::collections::BTreeSet<_>>(),
        [left.as_str(), right.as_str()].into_iter().collect());
    for (a, b) in [(&merge, &criss_cross), (&criss_cross, &merge)] {
        refuse(&primary, &["merge-base", a, b], "multiple best common ancestors");
    }

    let ordinary = run(stock, &primary, &scope, &["merge-base", &big_tip, &big_tip]);
    assert_eq!(ordinary.status.code(), Some(0), "{ordinary:?}");
    assert_eq!(ordinary.stdout, format!("{big_tip}\n").into_bytes());
    assert!(ordinary.stderr.is_empty(), "{ordinary:?}");
    refuse(&primary, &["merge-base", &big_tip, &big_tip], "decoded byte budget");
    refuse(&incomplete, &["merge-base", &left, &merge], "");
    refuse(&incomplete, &["merge-base", &merge, &merge], "");
    let missing = "0".repeat(root_id.len());
    for first in ["HEAD", &root_id[..8], &missing, &blob] {
        refuse(&primary, &["merge-base", first, &merge], "");
    }
    refuse(&primary, &["merge-base", "--all", &left, &merge], "");
    assert_eq!(ref_inventory_snapshot(&scope), before);

    fs::write(primary.join(".git/shallow"), format!("{left}\n")).unwrap();
    let shallow = ref_inventory_snapshot(&scope);
    refuse(&primary, &["merge-base", &left, &merge], "");
    assert_eq!(ref_inventory_snapshot(&scope), shallow);
    println!("{format}: 12 merge-base stock comparisons; 11 refusals; metadata unchanged");
}

enum ObjectFixtureScope {
    All,
    ExactObject,
    Nontag,
}

fn exact_object_fixture(
    stock: &Path, native: &Path, root: &Path, format: &str, test_scope: &ObjectFixtureScope,
) {
    let scope = root.join(format);
    let primary = scope.join("primary");
    let linked = scope.join("linked");
    let incomplete = scope.join("incomplete");
    let bare = scope.join("bare");
    for directory in [&primary, &incomplete, &bare] {
        fs::create_dir_all(directory).unwrap();
    }
    let git = |cwd: &Path, args: &[&str]| {
        checked(command(stock, cwd, &scope, args)
            .env("GIT_AUTHOR_NAME", "Fixture").env("GIT_AUTHOR_EMAIL", "fixture@example.invalid")
            .env("GIT_COMMITTER_NAME", "Fixture").env("GIT_COMMITTER_EMAIL", "fixture@example.invalid")
            .output().unwrap())
    };
    let revision = |name: &str| {
        String::from_utf8(git(&primary, &["rev-parse", name])).unwrap().trim_end().to_owned()
    };
    let object_format = format!("--object-format={format}");
    for directory in [&primary, &incomplete] {
        git(directory, &["init", "-q", "-b", "main", &object_format]);
    }
    git(&bare, &["init", "-q", "--bare", &object_format]);
    fs::write(primary.join("tracked"), b"fixture\n").unwrap();
    git(&primary, &["add", "--", "tracked"]);
    git(&primary, &["commit", "-qm", "root"]);
    let commit = revision("HEAD");
    let tree = revision("HEAD^{tree}");
    let blob = revision("HEAD:tracked");
    git(&primary, &["tag", "-a", "-m", "commit tag", "commit-tag", &commit]);
    git(&primary, &["tag", "-a", "-m", "tree tag", "tree-tag", &tree]);
    git(&primary, &["tag", "-a", "-m", "blob tag", "blob-tag", &blob]);
    let commit_tag = revision("refs/tags/commit-tag");
    let tree_tag = revision("refs/tags/tree-tag");
    let blob_tag = revision("refs/tags/blob-tag");
    git(&primary, &["tag", "-a", "-m", "nested tag", "nested-tag", &commit_tag]);
    let nested = revision("refs/tags/nested-tag");
    git(&primary, &["tag", "-a", "-m", "nested blob tag", "nested-blob", &blob_tag]);
    let nested_blob = revision("refs/tags/nested-blob");
    for id in [&commit, &nested, &nested_blob] {
        let object = format!(".git/objects/{}/{}", &id[..2], &id[2..]);
        let path = incomplete.join(&object);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::copy(primary.join(object), path).unwrap();
    }
    git(&primary, &["worktree", "add", "-q", "--detach", linked.to_str().unwrap()]);
    let before = ref_inventory_snapshot(&scope);
    let compare = |cwd: &Path, name: &str, suffix: &str, expected: &str| {
        let selector = format!("{name}{suffix}");
        let args = ["rev-parse", "--verify", &selector];
        let reference = run(stock, cwd, &scope, &args);
        let actual = run(native, cwd, &scope, &args);
        assert!(reference.status.success() && reference.stderr.is_empty(), "{reference:?}");
        assert_eq!(reference.stdout, format!("{expected}\n").into_bytes());
        assert!(actual.status.success() && actual.stderr.is_empty(), "{format}: {args:?}: {actual:?}");
        assert_eq!(actual.stdout, reference.stdout);
    };
    let refuse = |cwd: &Path, name: &str, suffix: &str, check_stock: bool| {
        let selector = format!("{name}{suffix}");
        let args = ["rev-parse", "--verify", &selector];
        if check_stock {
            let reference = run(stock, cwd, &scope, &args);
            assert_eq!(reference.status.code(), Some(128), "{reference:?}");
            assert!(reference.stdout.is_empty() && !reference.stderr.is_empty(), "{reference:?}");
        }
        let actual = run(native, cwd, &scope, &args);
        assert_eq!(actual.status.code(), Some(128), "{format}: {args:?}: {actual:?}");
        assert!(actual.stdout.is_empty() && !actual.stderr.is_empty(), "{actual:?}");
    };
    let absent = "0".repeat(commit.len());
    if !matches!(test_scope, ObjectFixtureScope::ExactObject) {
        for (id, expected) in [
            (&commit, &commit), (&tree, &tree), (&blob, &blob),
            (&commit_tag, &commit), (&tree_tag, &tree), (&blob_tag, &blob),
            (&nested, &commit), (&nested_blob, &blob),
        ] {
            compare(&primary, id, "^{}", expected);
        }
        compare(&linked, &nested_blob, "^{}", &blob);
        refuse(&primary, &absent, "^{}", true);
        refuse(&incomplete, &nested_blob, "^{}", true);
        refuse(&incomplete, &blob, "^{}", true);
        for name in ["HEAD", "refs/tags/blob-tag", &blob[..8], "HEAD:tracked"] {
            refuse(&primary, name, "^{}", false);
        }
        refuse(&primary, &format!("{blob}^{{blob}}"), "^{}", false);
        refuse(&primary, &"1".repeat(if format == "sha1" { 64 } else { 40 }), "^{}", false);
        refuse(&bare, &commit, "^{}", false);
        refuse(&primary.join(".git"), &commit, "^{}", false);
        assert_eq!(ref_inventory_snapshot(&scope), before);
        println!("{format}: 9 exact non-tag peel comparisons; 11 refusals; metadata unchanged");
    }

    if matches!(test_scope, ObjectFixtureScope::Nontag) {
        compare(&linked, &nested, "^{commit}", &commit);
        compare(&primary, &nested, "^{tree}", &tree);
        compare(&linked, &nested_blob, "^{blob}", &blob);
        compare(&incomplete, &nested_blob, "^{tag}", &nested_blob);
        compare(&incomplete, &nested_blob, "^{object}", &nested_blob);
        refuse(&primary, &tree, "^{blob}", true);
        refuse(&incomplete, &commit, "^{tree}", false);
        assert_eq!(ref_inventory_snapshot(&scope), before);
        println!("{format}: 5 adjacent explicit suffix comparisons; 2 refusals; metadata unchanged");
        return;
    }

    for id in [&commit, &tree, &blob, &commit_tag, &nested_blob] {
        compare(&primary, id, "^{object}", id);
    }
    compare(&linked, &nested_blob, "^{object}", &nested_blob);
    // Only the outer tag is present in this repository.
    compare(&incomplete, &nested_blob, "^{object}", &nested_blob);
    refuse(&primary, &absent, "^{object}", true);
    refuse(&incomplete, &blob, "^{object}", true);
    for name in ["HEAD", "refs/tags/blob-tag", &blob[..8], "HEAD:tracked", "HEAD@{0}"] {
        refuse(&primary, name, "^{object}", false);
    }
    refuse(&primary, &format!("{blob}^{{blob}}"), "^{object}", false);
    refuse(&primary, &"1".repeat(if format == "sha1" { 64 } else { 40 }), "^{object}", false);
    refuse(&bare, &commit, "^{object}", false);
    refuse(&primary.join(".git"), &commit, "^{object}", false);
    assert_eq!(ref_inventory_snapshot(&scope), before);
    println!("{format}: 7 exact object comparisons; 11 refusals; metadata unchanged");

    if matches!(test_scope, ObjectFixtureScope::ExactObject) {
        compare(&primary, &commit, "^{commit}", &commit);
        compare(&primary, &commit, "^{tree}", &tree);
        compare(&linked, &nested_blob, "^{blob}", &blob);
        compare(&incomplete, &nested_blob, "^{tag}", &nested_blob);
        refuse(&primary, &tree, "^{blob}", true);
        refuse(&incomplete, &commit, "^{tree}", false);
        assert_eq!(ref_inventory_snapshot(&scope), before);
        println!("{format}: 4 adjacent peel comparisons; 2 refusals; metadata unchanged");
        return;
    }

    for id in [&commit, &tree, &commit_tag, &tree_tag, &nested] {
        compare(&primary, id, "^{tree}", &tree);
    }
    compare(&linked, &nested, "^{tree}", &tree);
    compare(&primary, &commit, "^{commit}", &commit);
    compare(&linked, &nested, "^{commit}", &commit);

    for id in [&blob, &blob_tag, &absent] {
        refuse(&primary, id, "^{tree}", true);
    }
    for name in ["HEAD", "refs/tags/tree-tag", &commit[..8], "HEAD@{0}", "HEAD:tracked"] {
        refuse(&primary, name, "^{tree}", false);
    }
    refuse(&incomplete, &commit, "^{tree}", false);
    refuse(&incomplete, &nested, "^{tree}", true);
    refuse(&bare, &commit, "^{tree}", false);

    for id in [&blob, &blob_tag, &nested_blob] {
        compare(&primary, id, "^{blob}", &blob);
    }
    compare(&linked, &nested_blob, "^{blob}", &blob);
    for id in [&commit_tag, &tree_tag, &blob_tag, &nested, &nested_blob] {
        compare(&primary, id, "^{tag}", id);
    }
    compare(&incomplete, &nested_blob, "^{tag}", &nested_blob);

    for id in [&commit, &tree, &commit_tag, &tree_tag, &absent] {
        refuse(&primary, id, "^{blob}", true);
    }
    refuse(&incomplete, &nested_blob, "^{blob}", true);
    for name in ["HEAD", "refs/tags/blob-tag", &blob[..8], "HEAD:tracked"] {
        refuse(&primary, name, "^{blob}", false);
    }
    for id in [&commit, &tree, &blob, &absent] {
        refuse(&primary, id, "^{tag}", true);
    }
    assert_eq!(ref_inventory_snapshot(&scope), before);
    println!("{format}: 8 full-ID commit/tree comparisons; 11 refusals; metadata unchanged");
    println!("{format}: 10 full-ID blob/tag comparisons; 14 refusals; metadata unchanged");
}

fn ordered_directory_pair_fixture(
    stock: &Path, native: &Path, root: &Path, format: &str, mode: &str,
) {
    let scope = root.join(format);
    let primary = scope.join("primary checkout");
    let linked = scope.join("linked checkout");
    fs::create_dir_all(&primary).unwrap();
    let git = |args: &[&str]| {
        checked(command(stock, &primary, &scope, args)
            .env("GIT_AUTHOR_NAME", "Fixture")
            .env("GIT_AUTHOR_EMAIL", "fixture@example.invalid")
            .env("GIT_COMMITTER_NAME", "Fixture")
            .env("GIT_COMMITTER_EMAIL", "fixture@example.invalid")
            .output().unwrap())
    };
    let object_format = format!("--object-format={format}");
    git(&["init", "-q", "-b", "main", &object_format]);
    fs::write(primary.join("tracked"), b"fixture\n").unwrap();
    git(&["add", "--", "tracked"]);
    git(&["commit", "-qm", "Fixture"]);
    git(&["worktree", "add", "-q", "--detach", linked.to_str().unwrap()]);
    let primary_nested = primary.join("nested space");
    let linked_nested = linked.join("nested space");
    for path in [&primary_nested, &linked_nested] {
        fs::create_dir(path).unwrap();
    }

    let both = "--git-common-dir";
    let private = "--git-dir";
    let always_absolute = "--absolute-git-dir";
    let relative = "--path-format=relative";
    let absolute = "--path-format=absolute";
    if mode == "--rev-parse-linked-private-before-format" {
        let before = ref_inventory_snapshot(&scope);
        let cwd = linked_nested.to_str().unwrap();
        let default_private = checked(run(stock, &primary, &scope, &["-C", cwd, "rev-parse", private]));
        let default_path = std::str::from_utf8(&default_private).unwrap().strip_suffix('\n').unwrap();
        assert!(Path::new(default_path).is_absolute());
        let mut expected = default_private;
        expected.extend_from_slice(b"../../primary checkout/.git\n");
        let args = ["-C", cwd, "rev-parse", private, relative, both];
        for binary in [stock, native] {
            let result = run(binary, &primary, &scope, &args);
            assert_eq!(result.status.code(), Some(0), "{format} {args:?}: {result:?}");
            assert!(result.stderr.is_empty(), "{format} {args:?}: {result:?}");
            assert_eq!(result.stdout, expected, "{format} {args:?}");
        }
        assert_eq!(ref_inventory_snapshot(&scope), before);
        println!("{format}: 1 linked private-before-format stock comparison; metadata unchanged");
        return;
    }

    if mode == "--rev-parse-linked-private-relative-common-absolute" {
        let before = ref_inventory_snapshot(&scope);
        let cwd = linked_nested.to_str().unwrap();
        let mut expected = checked(run(stock, &primary, &scope, &["-C", cwd, "rev-parse", relative, private]));
        assert_eq!(expected, b"../../primary checkout/.git/worktrees/linked-checkout\n");
        let common = checked(run(stock, &primary, &scope, &["-C", cwd, "rev-parse", absolute, both]));
        let common_path = std::str::from_utf8(&common).unwrap().strip_suffix('\n').unwrap();
        assert!(Path::new(common_path).is_absolute());
        expected.extend_from_slice(&common);
        let args = ["-C", cwd, "rev-parse", relative, private, absolute, both];
        for binary in [stock, native] {
            let result = run(binary, &primary, &scope, &args);
            assert_eq!(result.status.code(), Some(0), "{format} {args:?}: {result:?}");
            assert!(result.stderr.is_empty(), "{format} {args:?}: {result:?}");
            assert_eq!(result.stdout, expected, "{format} {args:?}");
        }
        assert_eq!(ref_inventory_snapshot(&scope), before);
        println!("{format}: 1 linked private-relative then common-absolute stock comparison; metadata unchanged");
        return;
    }

    let cases = [
        &[relative, both, absolute, private][..],
        &[absolute, both, relative, private][..],
        &[relative, both, always_absolute][..],
        &[relative, always_absolute, both][..],
        &[both, relative, private][..],
        &[absolute, both, private][..],
    ];
    let before = ref_inventory_snapshot(&scope);
    for cwd in [&primary, &primary_nested, &linked, &linked_nested] {
        for selectors in cases {
            let mut args = vec!["-C", cwd.to_str().unwrap(), "rev-parse"];
            args.extend_from_slice(selectors);
            let expected = run(stock, &primary, &scope, &args);
            let actual = run(native, &primary, &scope, &args);
            assert_eq!(expected.status.code(), Some(0), "{format} {args:?}: {expected:?}");
            assert_eq!(actual.status.code(), Some(0), "{format} {args:?}: {actual:?}");
            assert!(expected.stderr.is_empty() && actual.stderr.is_empty(), "{format} {args:?}");
            assert_eq!(actual.stdout, expected.stdout, "{format} {args:?}");
            assert_eq!(actual.stdout.iter().filter(|&&b| b == b'\n').count(), 2, "{format} {args:?}");
        }
    }

    for selectors in [
        &[both, private][..],
        &[relative, both, both][..],
        &["--path-format=short", both, private][..],
        &[relative, both, private, always_absolute][..],
        &[relative, both, private, absolute][..],
        &[relative, both, "--git-path", "HEAD"][..],
        &[relative, both, "--verify", "HEAD"][..],
        &[relative, both, "--", private][..],
    ] {
        let mut args = vec!["rev-parse"];
        args.extend_from_slice(selectors);
        let result = run(native, &primary, &scope, &args);
        assert!(!result.status.success(), "{format} {args:?}: {result:?}");
        assert!(result.stdout.is_empty(), "{format} {args:?}: {result:?}");
    }
    assert_eq!(ref_inventory_snapshot(&scope), before);
    println!("{format}: 24 ordered Git-directory stock comparisons; 8 empty-output refusals; metadata unchanged");
}

fn unborn_repository_formats_fixture(stock: &Path, native: &Path, root: &Path) {
    for format in ["sha1", "sha256"] {
        let repo = root.join(format);
        let nested = repo.join("nested");
        fs::create_dir_all(&nested).unwrap();
        let object_format = format!("--object-format={format}");
        checked(run(stock, &repo, root, &[
            "init", "-q", "--template=", "--ref-format=files", "-b", "main", &object_format,
        ]));
        assert_eq!(fs::read(repo.join(".git/HEAD")).unwrap(), b"ref: refs/heads/main\n");
        assert!(!repo.join(".git/refs/heads/main").exists());
        assert!(!repo.join(".git/index").exists());

        let before = ref_inventory_snapshot(&repo);
        let object_line = format!("{format}\n");
        for cwd in [&repo, &nested] {
            for (flag, expected) in [
                ("--show-ref-format", b"files\n".as_slice()),
                ("--show-object-format", object_line.as_bytes()),
            ] {
                let args = ["rev-parse", flag];
                let oracle = run(stock, cwd, root, &args);
                let actual = run(native, cwd, root, &args);
                assert_eq!(oracle.status.code(), Some(0), "{cwd:?}: {args:?}: {oracle:?}");
                assert_eq!(actual.status.code(), oracle.status.code(), "{cwd:?}: {args:?}: {actual:?}");
                assert_eq!(oracle.stdout, expected, "{cwd:?}: {args:?}");
                assert_eq!(actual.stdout, oracle.stdout, "{cwd:?}: {args:?}");
                assert!(oracle.stderr.is_empty() && actual.stderr.is_empty(), "{oracle:?} {actual:?}");
            }
        }
        assert_eq!(ref_inventory_snapshot(&repo), before);
        println!("{format}: 4 unborn repository-format stock comparisons; metadata unchanged");
    }
}

fn main() {
    let args: Vec<_> = env::args_os().skip(1).collect();
    if let [stock, native, root, mode] = args.as_slice() && mode == "--rev-parse-unborn-formats" {
        let [stock, native, root] = [stock, native, root].map(Path::new);
        assert!(stock.is_absolute() && native.is_absolute() && root.is_absolute());
        fs::create_dir(root).unwrap();
        unborn_repository_formats_fixture(stock, native, root);
        return;
    }
    if let [stock, native, root, mode] = args.as_slice() && mode == "--ls-tree-utf8-text" {
        let [stock, native, root] = [stock, native, root].map(Path::new);
        assert!(stock.is_absolute() && native.is_absolute() && root.is_absolute());
        fs::create_dir(root).unwrap();
        for format in ["sha1", "sha256"] {
            utf8_tree_text_fixture(stock, native, root, format);
        }
        return;
    }
    if let [stock, native, root, mode] = args.as_slice() && mode == "--short-history-first-parent" {
        let [stock, native, root] = [stock, native, root].map(Path::new);
        assert!(stock.is_absolute() && native.is_absolute() && root.is_absolute());
        fs::create_dir(root).unwrap();
        for format in ["sha1", "sha256"] {
            short_history_first_parent_fixture(stock, native, root, format);
        }
        return;
    }
    if let [stock, native, root, mode] = args.as_slice()
        && matches!(mode.to_str(), Some("--short-history-dash-n" | "--short-history-compact-n" | "--short-history-long-n" | "--short-history-numeric" | "--short-history-skip" | "--short-history-skip-after"))
    {
        let [stock, native, root] = [stock, native, root].map(Path::new);
        assert!(stock.is_absolute() && native.is_absolute() && root.is_absolute());
        fs::create_dir(root).unwrap();
        for format in ["sha1", "sha256"] {
            short_history_count_fixture(stock, native, root, format, mode.to_str().unwrap());
        }
        return;
    }
    if let [stock, native, root, mode] = args.as_slice()
        && matches!(mode.to_str(), Some(
            "--status-v2-primary-add" | "--status-v2-primary-empty" | "--status-v2-primary-nested"
        ))
    {
        let [stock, native, root] = [stock, native, root].map(Path::new);
        assert!(stock.is_absolute() && native.is_absolute() && root.is_absolute());
        fs::create_dir(root).unwrap();
        for format in ["sha1", "sha256"] {
            status_v2_primary_fixture(stock, native, root, format, mode.to_str().unwrap());
        }
        return;
    }

    if let [stock, native, root, mode] = args.as_slice() && mode == "--cat-file-batch-type-size" {
        let [stock, native, root] = [stock, native, root].map(Path::new);
        assert!(stock.is_absolute() && native.is_absolute() && root.is_absolute());
        fs::create_dir(root).unwrap();
        for format in ["sha1", "sha256"] {
            cat_file_batch_check_fixture(stock, native, root, format, "--cat-file-batch-type-size");
        }
        return;
    }
    if let [stock, native, root, mode] = args.as_slice()
        && matches!(mode.to_str(), Some("--staged-blob-size" | "--typed-blob-bytes"))
    {
        let [stock, native, root] = [stock, native, root].map(Path::new);
        assert!(stock.is_absolute() && native.is_absolute() && root.is_absolute());
        fs::create_dir(root).unwrap();
        for format in ["sha1", "sha256"] {
            staged_blob_size_fixture(stock, native, root, format, mode == "--typed-blob-bytes");
        }
        return;
    }

    if let [stock, native, root, mode] = args.as_slice() && mode == "--staged-blob-bytes" {
        let [stock, native, root] = [stock, native, root].map(Path::new);
        assert!(stock.is_absolute() && native.is_absolute() && root.is_absolute());
        fs::create_dir(root).unwrap();
        for format in ["sha1", "sha256"] {
            staged_blob_bytes_fixture(stock, native, root, format);
        }
        return;
    }

    if let [stock, native, root, mode] = args.as_slice() && mode == "--ls-tree-batch-unicode" {
        let [stock, native, root] = [stock, native, root].map(Path::new);
        assert!(stock.is_absolute() && native.is_absolute() && root.is_absolute());
        fs::create_dir(root).unwrap();
        for format in ["sha1", "sha256"] {
            unicode_tree_batch_fixture(stock, native, root, format);
        }
        return;
    }

    if let [stock, native, root, mode] = args.as_slice()
        && mode == "--ls-tree-recursive-paths"
    {
        let [stock, native, root] = [stock, native, root].map(Path::new);
        assert!(stock.is_absolute() && native.is_absolute() && root.is_absolute());
        fs::create_dir(root).unwrap();
        for format in ["sha1", "sha256"] {
            recursive_tree_paths_fixture(stock, native, root, format);
        }
        return;
    }

    if let [stock, native, root, mode] = args.as_slice()
        && matches!(mode.to_str(), Some("--ls-tree-exact-nul" | "--ls-tree-names-nul" | "--ls-tree-names-lf" | "--ls-tree-records-lf" | "--ls-tree-directories" | "--ls-tree-option-order" | "--ls-tree-quoted-text" | "--ls-tree-object-only" | "--ls-tree-long" | "--ls-tree-direct-entry" | "--ls-tree-names-direct-entry" | "--cat-file-exists" | "--cat-file-batch-check" | "--cat-file-batch-check-packed" | "--cat-file-batch-check-packed-nul" | "--cat-file-binary-batch" | "--cat-file-binary-batch-nul" | "--cat-file-batch-command" | "--cat-file-batch-command-nul"))
    {
        let [stock, native, root] = [stock, native, root].map(Path::new);
        assert!(stock.is_absolute() && native.is_absolute() && root.is_absolute());
        fs::create_dir(root).unwrap();
        for format in ["sha1", "sha256"] {
            if mode == "--ls-tree-quoted-text" {
                quoted_tree_name_fixture(stock, native, root, format);
            } else if matches!(mode.to_str(), Some("--cat-file-binary-batch" | "--cat-file-binary-batch-nul" | "--cat-file-batch-command" | "--cat-file-batch-command-nul")) {
                cat_file_binary_batch_fixture(stock, native, root, format, mode.to_str().unwrap());
            } else if matches!(mode.to_str(), Some("--cat-file-batch-check" | "--cat-file-batch-check-packed" | "--cat-file-batch-check-packed-nul")) {
                cat_file_batch_check_fixture(stock, native, root, format, mode.to_str().unwrap());
            } else {
                if mode == "--ls-tree-long" {
                    exact_tree_long_fixture(stock, native, root, format);
                } else {
                    exact_tree_nul_fixture(stock, native, root, format, mode.to_str().unwrap());
                }
            }
        }
        return;
    }

    if let [stock, native, root, mode] = args.as_slice()
        && (mode == "--exact-tree-peel" || mode == "--exact-object-verify" || mode == "--exact-nontag-peel")
    {
        let [stock, native, root] = [stock, native, root].map(Path::new);
        assert!(stock.is_absolute() && native.is_absolute() && root.is_absolute());
        fs::create_dir(root).unwrap();
        for format in ["sha1", "sha256"] {
            let test_scope = if mode == "--exact-object-verify" {
                ObjectFixtureScope::ExactObject
            } else if mode == "--exact-nontag-peel" {
                ObjectFixtureScope::Nontag
            } else {
                ObjectFixtureScope::All
            };
            exact_object_fixture(stock, native, root, format, &test_scope);
        }
        return;
    }
    if let [stock, native, root, mode] = args.as_slice() && mode == "--exact-merge-base" {
        let [stock, native, root] = [stock, native, root].map(Path::new);
        assert!(stock.is_absolute() && native.is_absolute() && root.is_absolute());
        fs::create_dir(root).unwrap();
        for format in ["sha1", "sha256"] {
            exact_merge_base_fixture(stock, native, root, format);
        }
        return;
    }
    if let [stock, native, root, mode] = args.as_slice() && (mode == "--short-history-subject" || mode == "--short-history-framing") {
        let [stock, native, root] = [stock, native, root].map(Path::new);
        assert!(stock.is_absolute() && native.is_absolute() && root.is_absolute());
        fs::create_dir(root).unwrap();
        for format in ["sha1", "sha256"] {
            short_history_fixture(stock, native, root, format, mode == "--short-history-framing");
        }
        return;
    }
    if let [stock, native, root, mode] = args.as_slice() && (mode == "--limited-history-count" || mode == "--first-parent-history-count" || mode == "--first-parent-history-list") {
        let [stock, native, root] = [stock, native, root].map(Path::new);
        assert!(stock.is_absolute() && native.is_absolute() && root.is_absolute());
        fs::create_dir(root).unwrap();
        for format in ["sha1", "sha256"] {
            limited_history_count_fixture(stock, native, root, format, mode.to_str().unwrap());
        }
        return;
    }
    if let [stock, native, root, mode] = args.as_slice() && mode == "--exact-ancestry" {
        let [stock, native, root] = [stock, native, root].map(Path::new);
        assert!(stock.is_absolute() && native.is_absolute() && root.is_absolute());
        fs::create_dir(root).unwrap();
        for format in ["sha1", "sha256"] {
            exact_ancestry_fixture(stock, native, root, format);
        }
        return;
    }

    if let [stock, native, root, mode] = args.as_slice()
        && mode == "--symbolic-head-unborn-primary"
    {
        let [stock, native, root] = [stock, native, root].map(Path::new);
        assert!(stock.is_absolute() && native.is_absolute() && root.is_absolute());
        fs::create_dir(root).unwrap();
        for format in ["sha1", "sha256"] {
            unborn_symbolic_head_fixture(stock, native, root, format);
        }
        return;
    }
    if let [stock, native, root, mode] = args.as_slice()
        && (mode == "--symbolic-head" || mode == "--abbreviated-head")
    {
        let abbrev = mode == "--abbreviated-head";
        let [stock, native, root] = [stock, native, root].map(Path::new);
        assert!(stock.is_absolute() && native.is_absolute() && root.is_absolute());
        fs::create_dir(root).unwrap();
        for format in ["sha1", "sha256"] {
            symbolic_head_fixture(stock, native, root, format, abbrev);
        }
        return;
    }

    if let [stock, native, root, mode] = args.as_slice() && mode == "--status-primary-rename-spaced-edit" {
        let [stock, native, root] = [stock, native, root].map(Path::new);
        assert!(stock.is_absolute() && native.is_absolute() && root.is_absolute());
        fs::create_dir(root).unwrap();
        for format in ["sha1", "sha256"] {
            status_primary_rename_and_spaced_edit_fixture(stock, native, root, format);
        }
        return;
    }
    if let [stock, native, root, mode] = args.as_slice() && mode == "--status-primary-split-deletions" {
        let [stock, native, root] = [stock, native, root].map(Path::new);
        assert!(stock.is_absolute() && native.is_absolute() && root.is_absolute());
        fs::create_dir(root).unwrap();
        for format in ["sha1", "sha256"] {
            status_primary_split_deletions_fixture(stock, native, root, format);
        }
        return;
    }
    if let [stock, native, root, mode] = args.as_slice() && mode == "--status-linked-exact-rename" {
        let [stock, native, root] = [stock, native, root].map(Path::new);
        assert!(stock.is_absolute() && native.is_absolute() && root.is_absolute());
        fs::create_dir(root).unwrap();
        for format in ["sha1", "sha256"] {
            status_linked_exact_rename_fixture(stock, native, root, format);
        }
        return;
    }
    if let [stock, native, root, mode] = args.as_slice() && mode == "--ls-files-index" {
        let [stock, native, root] = [stock, native, root].map(Path::new);
        assert!(stock.is_absolute() && native.is_absolute() && root.is_absolute());
        fs::create_dir(root).unwrap();
        for format in ["sha1", "sha256"] {
            ls_files_index_fixture(stock, native, root, format);
        }
        return;
    }

    if let [stock, native, root, mode] = args.as_slice()
        && mode == "--rev-parse-bare-worktree-relative-c"
    {
        let [stock, native, root] = [stock, native, root].map(Path::new);
        assert!(stock.is_absolute() && native.is_absolute() && root.is_absolute());
        fs::create_dir(root).unwrap();
        primary_bare_worktree_relative_c_fixture(stock, native, root);
        return;
    }
    if let [stock, native, root, mode] = args.as_slice()
        && mode == "--rev-parse-root-prefix-relative-c"
    {
        let [stock, native, root] = [stock, native, root].map(Path::new);
        assert!(stock.is_absolute() && native.is_absolute() && root.is_absolute());
        fs::create_dir(root).unwrap();
        primary_root_prefix_relative_c_fixture(stock, native, root);
        return;
    }
    if let [stock, native, root, mode] = args.as_slice()
        && mode == "--rev-parse-common-dir-relative-c"
    {
        let [stock, native, root] = [stock, native, root].map(Path::new);
        assert!(stock.is_absolute() && native.is_absolute() && root.is_absolute());
        fs::create_dir(root).unwrap();
        primary_common_dir_relative_c_fixture(stock, native, root);
        return;
    }
    if let [stock, native, root, mode] = args.as_slice()
        && mode == "--rev-parse-toplevel-format-relative-c"
    {
        let [stock, native, root] = [stock, native, root].map(Path::new);
        assert!(stock.is_absolute() && native.is_absolute() && root.is_absolute());
        fs::create_dir(root).unwrap();
        primary_relative_toplevel_relative_c_fixture(stock, native, root);
        return;
    }
    if let [stock, native, root, mode] = args.as_slice() && mode == "--git-common-dir" {
        let [stock, native, root] = [stock, native, root].map(Path::new);
        assert!(stock.is_absolute() && native.is_absolute() && root.is_absolute());
        fs::create_dir(root).unwrap();
        for format in ["sha1", "sha256"] {
            git_common_dir_fixture(stock, native, root, format);
        }
        return;
    }
    if let [stock, native, root, mode] = args.as_slice()
        && mode == "--rev-parse-show-prefix-relative-c"
    {
        let [stock, native, root] = [stock, native, root].map(Path::new);
        assert!(stock.is_absolute() && native.is_absolute() && root.is_absolute());
        fs::create_dir(root).unwrap();
        primary_prefix_relative_c_fixture(stock, native, root);
        return;
    }
    if let [stock, native, root, mode] = args.as_slice()
        && mode == "--rev-parse-show-cdup-relative-c"
    {
        let [stock, native, root] = [stock, native, root].map(Path::new);
        assert!(stock.is_absolute() && native.is_absolute() && root.is_absolute());
        fs::create_dir(root).unwrap();
        primary_cdup_relative_c_fixture(stock, native, root);
        return;
    }
    if let [stock, native, root, mode] = args.as_slice()
        && mode == "--rev-parse-inside-prefix-relative-c"
    {
        let [stock, native, root] = [stock, native, root].map(Path::new);
        assert!(stock.is_absolute() && native.is_absolute() && root.is_absolute());
        fs::create_dir(root).unwrap();
        primary_inside_prefix_relative_c_fixture(stock, native, root);
        return;
    }
    if let [stock, native, root, mode] = args.as_slice() && mode == "--rev-parse-primary-unicode-location" {
        let [stock, native, root] = [stock, native, root].map(Path::new);
        assert!(stock.is_absolute() && native.is_absolute() && root.is_absolute());
        fs::create_dir(root).unwrap();
        for format in ["sha1", "sha256"] {
            primary_unicode_location_fixture(stock, native, root, format);
        }
        return;
    }
    if let [stock, native, root, mode] = args.as_slice()
        && mode == "--rev-parse-absolute-git-dir-relative-c"
    {
        let [stock, native, root] = [stock, native, root].map(Path::new);
        assert!(stock.is_absolute() && native.is_absolute() && root.is_absolute());
        fs::create_dir(root).unwrap();
        primary_absolute_git_dir_relative_c_fixture(stock, native, root);
        return;
    }
    if let [stock, native, root, mode] = args.as_slice()
        && (mode == "--rev-parse-location" || mode == "--rev-parse-layout-predicates"
            || mode == "--rev-parse-root-prefix" || mode == "--rev-parse-linked-root-prefix-at"
            || mode == "--rev-parse-bare-worktree-pair"
            || mode == "--rev-parse-default-common-dir" || mode == "--rev-parse-toplevel-formats"
            || mode == "--rev-parse-chained-root-prefix" || mode == "--rev-parse-prefix-cdup"
            || mode == "--rev-parse-git-dir" || mode == "--rev-parse-repository-format"
            || mode == "--rev-parse-shallow" || mode == "--rev-parse-git-path"
            || mode == "--rev-parse-packed-refs-path" || mode == "--rev-parse-merge-paths" || mode == "--rev-parse-shallow-path"
            || mode == "--rev-parse-info-exclude-path" || mode == "--rev-parse-cherry-pick-path" || mode == "--rev-parse-sequencer-paths"
            || mode == "--rev-parse-head-log-path" || mode == "--rev-parse-orig-head-path")
    {
        let [stock, native, root] = [stock, native, root].map(Path::new);
        assert!(stock.is_absolute() && native.is_absolute() && root.is_absolute());
        fs::create_dir(root).unwrap();
        for format in ["sha1", "sha256"] {
            let test_scope = if mode == "--rev-parse-default-common-dir" {
                WorktreeLocationScope::DefaultCommonDir
            } else if mode == "--rev-parse-toplevel-formats" {
                WorktreeLocationScope::TopLevelFormats
            } else if mode == "--rev-parse-chained-root-prefix" {
                WorktreeLocationScope::ChainedRootPrefix
            } else if mode == "--rev-parse-prefix-cdup" {
                WorktreeLocationScope::PrefixCdup
            } else if mode == "--rev-parse-bare-worktree-pair" {
                WorktreeLocationScope::BareWorktreePair
            } else if mode == "--rev-parse-linked-root-prefix-at" {
                WorktreeLocationScope::LinkedRootPrefixAt
            } else if mode == "--rev-parse-root-prefix" {
                WorktreeLocationScope::RootPrefix
            } else if mode == "--rev-parse-git-dir" {
                WorktreeLocationScope::GitDir
            } else if mode == "--rev-parse-layout-predicates" {
                WorktreeLocationScope::Predicates
            } else if mode == "--rev-parse-repository-format" {
                WorktreeLocationScope::Formats
            } else if mode == "--rev-parse-shallow" {
                WorktreeLocationScope::Shallow
            } else if mode == "--rev-parse-git-path" {
                WorktreeLocationScope::GitPath
            } else if mode == "--rev-parse-shallow-path" {
                WorktreeLocationScope::ShallowPath
            } else if mode == "--rev-parse-sequencer-paths" {
                WorktreeLocationScope::SequencerPaths
            } else if mode == "--rev-parse-cherry-pick-path" {
                WorktreeLocationScope::CherryPickPath
            } else if mode == "--rev-parse-info-exclude-path" {
                WorktreeLocationScope::InfoExcludePath
            } else if mode == "--rev-parse-merge-paths" {
                WorktreeLocationScope::MergePaths
            } else if mode == "--rev-parse-packed-refs-path" {
                WorktreeLocationScope::PackedRefsPath
            } else if mode == "--rev-parse-head-log-path" {
                WorktreeLocationScope::HeadLogPath
            } else if mode == "--rev-parse-orig-head-path" {
                WorktreeLocationScope::OrigHeadPath
            } else {
                WorktreeLocationScope::All
            };
            worktree_location_fixture(stock, native, root, format, test_scope);
        }
        return;
    }

    if let [stock, native, root, mode] = args.as_slice()
        && matches!(mode.to_str(), Some(
            "--rev-parse-directory-pair"
            | "--rev-parse-linked-private-before-format"
            | "--rev-parse-linked-private-relative-common-absolute"
        ))
    {
        let [stock, native, root] = [stock, native, root].map(Path::new);
        assert!(stock.is_absolute() && native.is_absolute() && root.is_absolute());
        fs::create_dir(root).unwrap();
        for format in ["sha1", "sha256"] {
            ordered_directory_pair_fixture(
                stock, native, root, format, mode.to_str().unwrap(),
            );
        }
        return;
    }

    if let [stock, native, root, mode] = args.as_slice() && mode == "--status-v2-linked-detached-head" {
        let [stock, native, root] = [stock, native, root].map(Path::new);
        assert!(stock.is_absolute() && native.is_absolute() && root.is_absolute());
        fs::create_dir(root).unwrap();
        for format in ["sha1", "sha256"] {
            status_v2_linked_detached_head_fixture(stock, native, root, format);
        }
        println!("linked detached HEAD: eight isolated status comparisons passed");
        return;
    }
    if let [stock, native, root, mode] = args.as_slice() && mode == "--status-v2-linked-local-upstream" {
        let [stock, native, root] = [stock, native, root].map(Path::new);
        assert!(stock.is_absolute() && native.is_absolute() && root.is_absolute());
        fs::create_dir(root).unwrap();
        for format in ["sha1", "sha256"] {
            status_v2_linked_local_upstream_fixture(stock, native, root, format);
        }
        println!("linked local upstream: four isolated status comparisons passed");
        return;
    }
    if let [stock, native, root, mode] = args.as_slice() && mode == "--status-v2-linked-text-path" {
        let [stock, native, root] = [stock, native, root].map(Path::new);
        assert!(stock.is_absolute() && native.is_absolute() && root.is_absolute());
        fs::create_dir(root).unwrap();
        for format in ["sha1", "sha256"] {
            status_v2_linked_text_path_fixture(stock, native, root, format);
        }
        return;
    }
    if let [stock, native, root, mode] = args.as_slice()
        && let Some(mode @ ("--show-changed-names" | "--show-exact-name-status" | "--diff-two-commit-status" | "--diff-two-commit-filter-status" | "--diff-two-commit-filter-names" | "--diff-two-commit-names" | "--diff-two-commit-literal-path" | "--diff-two-commit-literal-status" | "--diff-two-commit-literal-boundary" | "--show-first-parent"))
            = mode.to_str()
    {
        let [stock, native, root] = [stock, native, root].map(Path::new);
        assert!(stock.is_absolute() && native.is_absolute() && root.is_absolute());
        fs::create_dir(root).unwrap();
        for format in ["sha1", "sha256"] {
            show_changed_names_fixture(stock, native, root, format, mode);
        }
        return;
    }
    if let [stock, native, root, mode] = args.as_slice() && mode == "--status-unmerged" {
        let [stock, native, root] = [stock, native, root].map(Path::new);
        assert!(stock.is_absolute() && native.is_absolute() && root.is_absolute());
        fs::create_dir(root).unwrap();
        for format in ["sha1", "sha256"] {
            status_unmerged_fixture(stock, native, root, format);
        }
        return;
    }
    if let [stock, native, root, mode] = args.as_slice() && mode == "--status-filemode" {
        let [stock, native, root] = [stock, native, root].map(Path::new);
        assert!(stock.is_absolute() && native.is_absolute() && root.is_absolute());
        fs::create_dir(root).unwrap();
        for format in ["sha1", "sha256"] {
            status_filemode_fixture(stock, native, root, format);
        }
        return;
    }
    if let [stock, native, root, mode] = args.as_slice() && mode == "--status-literal-path" {
        let [stock, native, root] = [stock, native, root].map(Path::new);
        assert!(stock.is_absolute() && native.is_absolute() && root.is_absolute());
        fs::create_dir(root).unwrap();
        for format in ["sha1", "sha256"] {
            status_literal_path_fixture(stock, native, root, format);
        }
        return;
    }
    if let [stock, native, root, mode] = args.as_slice() && mode == "--status-v1-branch-framing" {
        let [stock, native, root] = [stock, native, root].map(Path::new);
        assert!(stock.is_absolute() && native.is_absolute() && root.is_absolute());
        fs::create_dir(root).unwrap();
        for format in ["sha1", "sha256"] {
            status_v1_branch_framing_fixture(stock, native, root, format);
        }
        return;
    }

    if let [stock, native, root, mode] = args.as_slice() && mode == "--status-local-upstream" {
        let [stock, native, root] = [stock, native, root].map(Path::new);
        assert!(stock.is_absolute() && native.is_absolute() && root.is_absolute());
        fs::create_dir(root).unwrap();
        for format in ["sha1", "sha256"] {
            status_local_upstream_fixture(stock, native, root, format);
        }
        return;
    }

    if let [stock, native, root, mode] = args.as_slice() && mode == "--status-no-ahead-behind" {
        let [stock, native, root] = [stock, native, root].map(Path::new);
        assert!(stock.is_absolute() && native.is_absolute() && root.is_absolute());
        fs::create_dir(root).unwrap();
        for format in ["sha1", "sha256"] {
            status_no_ahead_behind_fixture(stock, native, root, format);
        }
        return;
    }
    if let [stock, native, root, mode] = args.as_slice() && mode == "--status-show-stash" {
        let [stock, native, root] = [stock, native, root].map(Path::new);
        assert!(stock.is_absolute() && native.is_absolute() && root.is_absolute());
        fs::create_dir(root).unwrap();
        for format in ["sha1", "sha256"] {
            status_show_stash_fixture(stock, native, root, format);
        }
        return;
    }
    if let [stock, native, root, mode] = args.as_slice()
        && matches!(mode.to_str(), Some("--show-ref-quiet-listing" | "--show-ref-same-name" | "--show-ref-quiet-multi" | "--show-ref-missing-middle"))
    {
        let [stock, native, root] = [stock, native, root].map(Path::new);
        assert!(stock.is_absolute() && native.is_absolute() && root.is_absolute());
        fs::create_dir(root).unwrap();
        for format in ["sha1", "sha256"] {
            show_ref_quiet_listing_fixture(stock, native, root, format, mode.to_str().unwrap());
        }
        return;
    }
    if let [stock, native, root, mode] = args.as_slice()
        && matches!(mode.to_str(), Some("--ref-inventory-type" | "--ref-inventory-tag-formats" | "--ref-inventory-tag-prefix" | "--show-ref-nested-tag"))
    {
        let [stock, native, root] = [stock, native, root].map(Path::new);
        assert!(stock.is_absolute() && native.is_absolute() && root.is_absolute());
        fs::create_dir(root).unwrap();
        for format in ["sha1", "sha256"] {
            ref_inventory_type_fixture(stock, native, root, format, mode.to_str().unwrap());
        }
        return;
    }
    if let [stock, native, root, mode] = args.as_slice()
        && matches!(mode.to_str(), Some("--ref-inventory-count" | "--ref-inventory-count-split"))
    {
        let [stock, native, root] = [stock, native, root].map(Path::new);
        assert!(stock.is_absolute() && native.is_absolute() && root.is_absolute());
        fs::create_dir(root).unwrap();
        for format in ["sha1", "sha256"] {
            ref_inventory_count_fixture(stock, native, root, format, mode == "--ref-inventory-count-split");
        }
        return;
    }
    if let [stock, native, root, mode] = args.as_slice() && mode == "--ref-inventory" {
        let [stock, native, root] = [stock, native, root].map(Path::new);
        assert!(stock.is_absolute() && native.is_absolute() && root.is_absolute());
        fs::create_dir(root).unwrap();
        for format in ["sha1", "sha256"] {
            ref_inventory_fixture(stock, native, root, format);
        }
        return;
    }
    if let [stock, native, root, mode] = args.as_slice() && mode == "--ref-names" {
        let [stock, native, root] = [stock, native, root].map(Path::new);
        assert!(stock.is_absolute() && native.is_absolute() && root.is_absolute());
        fs::create_dir(root).unwrap();
        for format in ["sha1", "sha256"] {
            ref_names_fixture(stock, native, root, format);
        }
        return;
    }
    let status_exact_rename = args.get(3).is_some_and(|arg| arg == "--status-exact-rename");
    let integrated = args.get(3).is_some_and(|arg| arg == "--staged-raw-unborn-exact");
    let staged_raw_exact = args.get(3).is_some_and(|arg| arg == "--staged-raw-exact");
    let staged_numstat_nul = args.get(3).is_some_and(|arg| arg == "--staged-numstat-nul");
    let staged_numstat_text = args.get(3).is_some_and(|arg| arg == "--staged-numstat-text");
    let rename_report = args.get(3).is_some_and(|arg| arg == "--staged-stat-rename");
    let stat_summary = args.get(3).is_some_and(|arg| arg == "--staged-stat-summary");
    let staged_summary = args.get(3).is_some_and(|arg| arg == "--staged-summary");
    let staged_integration = args.get(3).is_some_and(|arg| arg == "--staged-report-integration");
    let staged_raw = args.get(3).is_some_and(|arg| arg == "--staged-raw");
    let cached = args.get(3).is_some_and(|arg| arg == "--cached");
    let detail = args.get(3).is_some_and(|arg| arg == "--linked-detail");
    let cached_detail = args.get(3).is_some_and(|arg| arg == "--cached-detail");
    let head_detail = args.get(3).is_some_and(|arg| arg == "--head-detail");
    let path_detail = args.get(3).is_some_and(|arg| arg == "--path-detail");
    assert_eq!(
        args.len(),
        if status_exact_rename || integrated || staged_raw_exact || rename_report || stat_summary || staged_summary || staged_integration || staged_numstat_nul || staged_numstat_text || staged_raw || cached || detail || cached_detail || head_detail || path_detail {
            4
        } else {
            3
        }
    );
    let [stock, native, root] = [&args[0], &args[1], &args[2]].map(Path::new);
    assert!(stock.is_absolute() && native.is_absolute() && root.is_absolute());
    fs::create_dir(root).unwrap();
    for format in ["sha1", "sha256"] {
        if status_exact_rename || integrated || staged_raw_exact || rename_report || stat_summary || staged_summary || staged_integration || staged_numstat_nul || staged_numstat_text || staged_raw {
            let scope = root.join(format);
            fs::create_dir_all(scope.join("temp")).unwrap();
            if status_exact_rename {
                status_exact_rename_fixture(stock, native, &scope, format);
            } else if rename_report {
                staged_stat_rename_fixture(stock, native, &scope, format);
            } else if stat_summary || staged_summary || staged_integration {
                staged_summary_fixture(stock, native, &scope, format, staged_integration, stat_summary);
            } else if staged_numstat_text {
                staged_numstat_text_fixture(stock, native, &scope, format);
            } else if staged_numstat_nul {
                staged_numstat_nul_fixture(stock, native, &scope, format);
            } else {
                if integrated {
                    staged_raw_unborn_fixture(stock, native, &scope, format);
                }
                staged_raw_fixture(stock, native, &scope, format, staged_raw_exact || integrated, integrated);
            }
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
