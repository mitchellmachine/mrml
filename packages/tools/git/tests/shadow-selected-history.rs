// Compile with rustc and pass STOCK_GIT MRML_GIT NEW_SCRATCH, all absolute paths.
// Stock Git provisions the disposable local clone and supplies independent expected bytes.
use std::{
    env, fs,
    path::Path,
    process::{Command, Output},
};

fn run(exe: &Path, cwd: &Path, args: &[&str], home: &Path) -> Output {
    Command::new(exe)
        .args(args)
        .current_dir(cwd)
        .env("HOME", home)
        .env("USERPROFILE", home)
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_CONFIG_GLOBAL", home.join("empty-config"))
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
    assert_eq!(args.len(), 3);
    let (stock, native, root) = (
        Path::new(&args[0]),
        Path::new(&args[1]),
        Path::new(&args[2]),
    );
    assert!(stock.is_absolute() && native.is_absolute() && root.is_absolute());
    fs::create_dir(root).unwrap();
    for fmt in ["sha1", "sha256"] {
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
