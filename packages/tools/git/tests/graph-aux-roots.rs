// rustc graph-aux-roots.rs, then pass absolute stock Git, native Git and fresh scratch paths.
use std::{
    env, fs,
    path::Path,
    process::{Command, Output},
};
fn ok(result: Output) -> String {
    assert!(
        result.status.success(),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
    String::from_utf8(result.stdout).unwrap().trim().to_owned()
}
fn main() {
    let args: Vec<_> = env::args_os().skip(1).collect();
    assert_eq!(args.len(), 3);
    let [stock, native, root] = [&args[0], &args[1], &args[2]].map(Path::new);
    assert!(stock.is_absolute() && native.is_absolute() && root.is_absolute());
    fs::create_dir(root).unwrap();
    for format in ["sha1", "sha256"] {
        let repo = root.join(format);
        fs::create_dir(&repo).unwrap();
        let run = |exe: &Path, args: &[&str]| {
            Command::new(exe)
                .args(args)
                .current_dir(&repo)
                .env_clear()
                .envs(env::vars_os().filter(|(key, _)| {
                    matches!(key.to_str(), Some("SystemRoot" | "WINDIR" | "TEMP" | "TMP"))
                }))
                .env("PATH", root.join("empty-path"))
                .env("HOME", root)
                .env("USERPROFILE", root)
                .env("GIT_CONFIG_NOSYSTEM", "1")
                .env("GIT_CONFIG_GLOBAL", root.join("empty-config"))
                .output()
                .unwrap()
        };
        let git = |args: &[&str]| run(stock, args);
        ok(git(&[
            "init",
            "-b",
            "main",
            &format!("--object-format={format}"),
        ]));
        ok(git(&["config", "user.name", "Fixture"]));
        ok(git(&["config", "user.email", "fixture@example.invalid"]));
        ok(git(&["commit", "--allow-empty", "-m", "base"]));
        let base = ok(git(&["rev-parse", "HEAD"]));
        ok(git(&["commit", "--allow-empty", "-m", "reflog only"]));
        let historical = ok(git(&["rev-parse", "HEAD"]));
        ok(git(&["reset", "--soft", &base]));
        fs::write(repo.join("staged"), b"index only\n").unwrap();
        ok(git(&["add", "staged"]));
        let staged = ok(git(&["rev-parse", ":staged"]));
        assert_eq!(ok(git(&["rev-list", "--all"])), base);
        let reachability = ok(git(&["fsck", "--unreachable", "--no-reflogs"]));
        assert!(reachability.lines().any(|row| row.ends_with(&historical)));
        assert!(!reachability.lines().any(|row| row.ends_with(&staged)));
        ok(git(&["fsck", "--full", "--strict"]));
        let graph = || run(native, &["fsck", "--ref-graph"]);
        ok(graph());
        for (label, id) in [("reflog", &historical), ("index", &staged)] {
            let file = repo.join(".git/objects").join(&id[..2]).join(&id[2..]);
            let held = repo.join("held-object");
            fs::rename(&file, &held).unwrap();
            let native_missing = graph();
            let stock_missing = git(&["fsck", "--full", "--strict"]);
            fs::rename(&held, &file).unwrap();
            assert!(!native_missing.status.success() && native_missing.stdout.is_empty());
            assert!(!stock_missing.status.success());
            fs::write(repo.join(format!("oracle-{label}")), id).unwrap();
            ok(graph());
            println!("PASS {format}: missing {label} root refused by both clients");
        }
        let sibling = root.join(format!("{format} sibling"));
        let sibling_path = sibling.to_str().unwrap();
        ok(git(&["worktree", "add", "--detach", sibling_path, &base]));
        let sibling_git = |args: &[&str]| {
            let mut command = vec!["-C", sibling_path];
            command.extend_from_slice(args);
            git(&command)
        };
        ok(sibling_git(&[
            "commit",
            "--allow-empty",
            "-m",
            "sibling reflog only",
        ]));
        let sibling_reflog = ok(sibling_git(&["rev-parse", "HEAD"]));
        ok(sibling_git(&["reset", "--soft", &base]));
        ok(sibling_git(&[
            "commit",
            "--allow-empty",
            "-m",
            "sibling detached tip",
        ]));
        let sibling_head = ok(sibling_git(&["rev-parse", "HEAD"]));
        fs::write(sibling.join("stage"), b"sibling index only\n").unwrap();
        ok(sibling_git(&["add", "stage"]));
        let sibling_index = ok(sibling_git(&["rev-parse", ":stage"]));
        ok(git(&["pack-refs", "--all"]));
        ok(git(&["fsck", "--full", "--strict"]));
        ok(graph());
        for (label, oid) in [
            ("head", sibling_head),
            ("reflog", sibling_reflog),
            ("index", sibling_index),
        ] {
            let file = repo.join(".git/objects").join(&oid[..2]).join(&oid[2..]);
            let held = repo.join("held-sibling-object");
            fs::rename(&file, &held).unwrap();
            let native_missing = graph();
            let stock_missing = git(&["fsck", "--full", "--strict"]);
            let scoped = run(native, &["fsck", "--ref-graph", "--current-worktree"]);
            fs::rename(&held, &file).unwrap();
            assert!(!native_missing.status.success() && native_missing.stdout.is_empty());
            assert!(!stock_missing.status.success());
            ok(scoped);
            fs::write(repo.join(format!("oracle-sibling-{label}")), oid).unwrap();
            ok(graph());
            println!("PASS {format}: missing sibling {label} refused by both clients");
        }
    }
}
