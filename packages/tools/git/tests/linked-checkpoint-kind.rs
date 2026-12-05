//! Run against an installed stock Git and a native release binary in disposable worktrees.
use std::{
    env, fs,
    path::Path,
    process::{Command, Output},
};

fn run(exe: &Path, cwd: &Path, scope: &Path, args: &[&str]) -> Output {
    Command::new(exe)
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
        .env("GIT_CONFIG_GLOBAL", scope.join("missing-config"))
        .env("GIT_OPTIONAL_LOCKS", "0")
        .output()
        .unwrap()
}

fn success(output: Output) -> Vec<u8> {
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    output.stdout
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
        let git = |cwd: &Path, args: &[&str]| success(run(stock, cwd, root, args));
        let oid = |cwd: &Path, args: &[&str]| {
            String::from_utf8(git(cwd, args)).unwrap().trim().to_owned()
        };
        git(
            &repo,
            &["init", "-b", "main", &format!("--object-format={format}")],
        );
        git(&repo, &["config", "user.name", "Fixture"]);
        git(&repo, &["config", "user.email", "fixture@example.invalid"]);
        git(&repo, &["config", "core.autocrlf", "false"]);
        fs::write(repo.join("tracked"), b"base\n").unwrap();
        git(&repo, &["add", "tracked"]);
        git(&repo, &["commit", "-m", "base"]);
        let linked = root.join(format!("{format} linked"));
        git(
            &repo,
            &["worktree", "add", "--detach", linked.to_str().unwrap()],
        );
        fs::write(linked.join("tracked"), b"disposable checkpoint\n").unwrap();
        let checkpoint = oid(&linked, &["stash", "create", "fixture"]);
        let blob = oid(&linked, &["rev-parse", "HEAD:tracked"]);
        let marker = fs::read_to_string(linked.join(".git")).unwrap();
        let admin = Path::new(marker.trim().strip_prefix("gitdir: ").unwrap());
        let primary = fs::read(repo.join(".git/index")).unwrap();
        let index = fs::read(admin.join("index")).unwrap();
        let head = fs::read(admin.join("HEAD")).unwrap();

        for (id, expected) in [(&checkpoint, "commit"), (&blob, "blob")] {
            let command = ["cat-file", "-t", id];
            assert_eq!(oid(&linked, &command), expected);
            let actual = success(run(native, &linked, root, &command));
            assert_eq!(String::from_utf8(actual).unwrap().trim(), expected);
        }
        let missing = "1".repeat(checkpoint.len());
        let command = ["cat-file", "-t", &missing];
        for exe in [stock, native] {
            let result = run(exe, &linked, root, &command);
            assert!(!result.status.success() && result.stdout.is_empty());
        }
        assert_eq!(fs::read(admin.join("HEAD")).unwrap(), head);
        assert_eq!(fs::read(admin.join("index")).unwrap(), index);
        assert_eq!(fs::read(repo.join(".git/index")).unwrap(), primary);
        assert_eq!(
            fs::read(linked.join("tracked")).unwrap(),
            b"disposable checkpoint\n"
        );
        assert_eq!(fs::read(repo.join("tracked")).unwrap(), b"base\n");
        assert!(!repo.join(".git/refs/stash").exists());
        println!(
            "PASS {format}: linked checkpoint commit, wrong kind, missing object and no repository changes"
        );
    }
}
