// Compile with rustc. Pass native CLI, stock oracle, prepared disposable repo,
// selected tip, fixture public-key directory, other public-key directory, new scratch.
// The source must be the local signing-session.ps1 publication-chain fixture.
use std::{
    env, fs,
    path::Path,
    process::{Command, Output},
};
fn copy_objects(from: &Path, to: &Path) {
    fs::create_dir(to).unwrap();
    for e in fs::read_dir(from).unwrap() {
        let e = e.unwrap();
        let p = to.join(e.file_name());
        let t = e.file_type().unwrap();
        if t.is_dir() {
            copy_objects(&e.path(), &p)
        } else {
            assert!(t.is_file() && e.file_name() != "alternates");
            fs::copy(e.path(), p).unwrap();
        }
    }
}
fn ok(o: Output) -> Vec<u8> {
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    o.stdout
}
fn refuse(o: Output) {
    assert!(!o.status.success() && o.stdout.is_empty());
}
fn main() {
    let a: Vec<String> = env::args().skip(1).collect();
    assert_eq!(a.len(), 7);
    let src = Path::new(&a[2]).join(".git");
    let tip = &a[3];
    let dst = Path::new(&a[6]);
    fs::create_dir(dst).unwrap();
    let admin = dst.join(".git");
    fs::create_dir(&admin).unwrap();
    copy_objects(&src.join("objects"), &admin.join("objects"));
    for d in ["refs/heads", "refs/notes"] {
        fs::create_dir_all(admin.join(d)).unwrap();
    }
    let notes = "refs/notes/mrml-ml-dsa-65-v1";
    fs::copy(src.join(notes), admin.join(notes)).unwrap();
    fs::write(
        admin.join("config"),
        if tip.len() == 64 {
            "[core]\nrepositoryformatversion = 1\n[extensions]\nobjectFormat = sha256\n"
        } else {
            "[core]\nrepositoryformatversion = 0\n"
        },
    )
    .unwrap();
    fs::write(admin.join("HEAD"), "ref: refs/heads/main\n").unwrap();
    fs::write(admin.join("refs/heads/main"), format!("{tip}\n")).unwrap();
    let fetch = format!("{tip}\t\tbranch 'main' of disposable\n");
    fs::write(admin.join("FETCH_HEAD"), &fetch).unwrap();
    let run = |native: bool, args: &[&str]| {
        let mut c = Command::new(&a[if native { 0 } else { 1 }]);
        c.current_dir(dst)
            .args(args)
            .env("HOME", dst)
            .env("USERPROFILE", dst)
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("GIT_CONFIG_GLOBAL", dst.join("empty-config"))
            .env_remove("SSH_AUTH_SOCK");
        if native {
            c.env("PATH", dst.join("empty-path"))
                .env("MRML_GIT_EXPERIMENTAL_SSH", "1");
        }
        c.output().unwrap()
    };
    let allowed = Path::new(&a[4]).join("allowed-signers");
    let wrong = Path::new(&a[5]).join("allowed-signers");
    let pq = Path::new(&a[4]).join("ml-dsa.pub");
    let wrongpq = Path::new(&a[5]).join("ml-dsa.pub");
    for args in [
        vec!["rev-parse", "--verify", "FETCH_HEAD^{commit}"],
        vec!["rev-parse", "--is-shallow-repository"],
        vec!["rev-list", "--count", tip],
    ] {
        assert_eq!(ok(run(true, &args)), ok(run(false, &args)));
    }
    ok(run(false, &["fsck", "--full", "--strict"]));
    ok(run(true, &["fsck"]));
    let setting = format!("gpg.ssh.allowedSignersFile={}", allowed.display());
    let rows = String::from_utf8(ok(run(
        false,
        &[
            "-c",
            "gpg.format=ssh",
            "-c",
            &setting,
            "log",
            "--format=%H %G? %GF",
            tip,
        ],
    )))
    .unwrap();
    assert_eq!(rows.lines().count(), 2);
    assert!(rows.lines().all(|s| s.contains(" G SHA256:")));
    let projection = |native, pin: &Path, revision: &str| {
        let setting = format!("gpg.ssh.allowedSignersFile={}", pin.display());
        run(
            native,
            &[
                "-c",
                "gpg.format=ssh",
                "-c",
                "log.showSignature=false",
                "-c",
                &setting,
                "log",
                "--format=%H %G? %GF",
                revision,
            ],
        )
    };
    for revision in [tip.as_str(), notes] {
        assert_eq!(
            ok(projection(true, &allowed, revision)),
            ok(projection(false, &allowed, revision))
        );
    }
    refuse(projection(true, &wrong, tip));
    refuse(run(
        true,
        &[
            "-c",
            "gpg.format=ssh",
            "-c",
            "log.showSignature=false",
            "-c",
            "gpg.ssh.program=unused",
            "log",
            "--format=%H %G? %GF",
            tip,
        ],
    ));
    ok(run(true, &["fsck", "--loose-hashes"]));
    refuse(run(true, &["fsck", "--full", "--strict"]));
    // Create an unrelated loose-object name containing valid bytes for another ID.
    let directory = admin.join("objects").join(&tip[..2]);
    let stray = directory.join("0".repeat(tip.len() - 2));
    assert!(!stray.exists());
    fs::copy(directory.join(&tip[2..]), &stray).unwrap();
    refuse(run(true, &["fsck", "--loose-hashes"]));
    fs::remove_file(stray).unwrap();
    let dual = |s: &Path, p: &Path| {
        run(
            true,
            &[
                "verify-dual",
                "--all",
                tip,
                s.to_str().unwrap(),
                p.to_str().unwrap(),
            ],
        )
    };
    ok(dual(&allowed, &pq));
    refuse(dual(&wrong, &pq));
    refuse(dual(&allowed, &wrongpq));
    fs::write(admin.join("FETCH_HEAD"), fetch.repeat(2)).unwrap();
    refuse(run(true, &["rev-parse", "--verify", "FETCH_HEAD^{commit}"]));
    fs::write(admin.join("FETCH_HEAD"), fetch).unwrap();
    let old = b"fixture-A\0\xff\r\n";
    let new = b"fixture-B\0\xfe\n";
    let binary = dst.join("sample.bin");
    fs::write(&binary, old).unwrap();
    ok(run(true, &["stage", "sample.bin"]));
    fs::write(&binary, new).unwrap();
    let index = fs::read(admin.join("index")).unwrap();
    let output = ok(run(true, &["diff", "sample.bin"]));
    assert_eq!(output, b"diff --mrml a/sample.bin b/sample.bin\nBinary files a/sample.bin and b/sample.bin differ\n\n");
    assert_eq!(fs::read(binary).unwrap(), new);
    assert_eq!(fs::read(admin.join("index")).unwrap(), index);
    assert_eq!(ok(run(false, &["show", ":sample.bin"])), old);
    // Make an ordinary merge above the signed chain; the shared signed parent
    // must appear once and a trust failure there must suppress the whole output.
    let tree = String::from_utf8(ok(run(false, &["rev-parse", "HEAD^{tree}"]))).unwrap();
    let child = |parents: &[&str], msg: &str| {
        let mut args = vec![
            "-c",
            "user.name=Fixture",
            "-c",
            "user.email=fixture@example.invalid",
            "-c",
            "commit.gpgSign=false",
            "commit-tree",
            tree.trim(),
            "-m",
            msg,
        ];
        for parent in parents {
            args.extend(["-p", parent]);
        }
        String::from_utf8(ok(run(false, &args)))
            .unwrap()
            .trim()
            .to_owned()
    };
    let left = child(&[tip], "left");
    let right = child(&[tip], "right");
    let merge = child(&[&left, &right], "merge");
    ok(run(false, &["update-ref", "refs/heads/merged", &merge]));
    let expected = ok(projection(false, &allowed, &merge));
    assert_eq!(expected.split(|b| *b == b'\n').count() - 1, 5);
    assert_eq!(ok(projection(true, &allowed, &merge)), expected);
    refuse(projection(true, &wrong, &merge));
    let empty = dst.join("empty-policy");
    fs::write(&empty, b"").unwrap();
    refuse(projection(true, &empty, &merge));
    let packs = admin.join("objects/pack");
    fs::create_dir_all(&packs).unwrap();
    let prefix = packs.join("pack");
    let hash = String::from_utf8(ok(run(
        false,
        &[
            "-c",
            "pack.writeReverseIndex=false",
            "pack-objects",
            "--all",
            prefix.to_str().unwrap(),
        ],
    )))
    .unwrap();
    let hash = hash.trim();
    let index = packs.join(format!("pack-{hash}.idx"));
    ok(run(false, &["verify-pack", index.to_str().unwrap()]));
    ok(run(true, &["fsck", "--pack-pair", hash]));
    refuse(run(true, &["fsck", "--pack-pair", &"0".repeat(hash.len())]));
    fs::write(dst.join("oracle-merge-rows"), expected).unwrap();
    let extra_tip = child(&[&merge], "second inventory");
    ok(run(
        false,
        &["update-ref", "refs/heads/inventory", &extra_tip],
    ));
    let second = String::from_utf8(ok(run(
        false,
        &[
            "-c",
            "pack.writeReverseIndex=false",
            "pack-objects",
            "--all",
            prefix.to_str().unwrap(),
        ],
    )))
    .unwrap();
    let second = second.trim();
    assert_ne!(second, hash);
    let second_index = packs.join(format!("pack-{second}.idx"));
    ok(run(false, &["verify-pack", second_index.to_str().unwrap()]));
    let storage = || run(true, &["fsck", "--local-storage"]);
    assert!(String::from_utf8(ok(storage()))
        .unwrap()
        .ends_with(" and 2 pack/index pairs\n"));
    ok(run(true, &["fsck", "--commit-graph-at", &merge]));
    refuse(run(true, &["fsck", "--commit-graph-at", tree.trim()]));
    let held = dst.join("held-index");
    fs::rename(&second_index, &held).unwrap();
    refuse(storage());
    fs::copy(&index, &second_index).unwrap();
    refuse(storage());
    fs::remove_file(&second_index).unwrap();
    fs::rename(&held, &second_index).unwrap();
    let alternates = admin.join("objects/info/alternates");
    fs::create_dir_all(alternates.parent().unwrap()).unwrap();
    fs::write(&alternates, b"fixture-only\n").unwrap();
    refuse(storage());
    fs::remove_file(alternates).unwrap();
    let extra = packs.join("fixture-sidecar");
    fs::write(&extra, b"").unwrap();
    refuse(storage());
    fs::remove_file(extra).unwrap();
    ok(storage());
    ok(run(
        false,
        &[
            "-c",
            "user.name=Fixture",
            "-c",
            "user.email=fixture@example.invalid",
            "tag",
            "-a",
            "fixture",
            "-m",
            "fixture",
            &merge,
        ],
    ));
    let blob = String::from_utf8(ok(run(false, &["hash-object", "-w", "sample.bin"]))).unwrap();
    let blob = blob.trim();
    ok(run(false, &["update-ref", "refs/fixture/blob", blob]));
    ok(run(false, &["pack-refs", "--all"]));
    ok(run(
        false,
        &["update-ref", "refs/remotes/fixture/main", &merge],
    ));
    ok(run(false, &["fsck", "--full", "--strict"]));
    let refs = ok(run(false, &["for-each-ref"]))
        .iter()
        .filter(|b| **b == b'\n')
        .count()
        + 1;
    let graph = || run(true, &["fsck", "--ref-graph"]);
    assert_eq!(
        ok(graph()),
        format!("validated object links from {refs} ref roots including HEAD, plus registered worktree HEADs, indexes and reflogs\n")
            .as_bytes()
    );
    let blob_file = admin.join("objects").join(&blob[..2]).join(&blob[2..]);
    let held = dst.join("held-blob");
    fs::rename(&blob_file, &held).unwrap();
    let native_missing = graph();
    let stock_missing = run(false, &["fsck", "--full", "--strict"]);
    fs::rename(&held, &blob_file).unwrap();
    refuse(native_missing);
    assert!(!stock_missing.status.success());
    ok(graph());
    println!("PASS {}-hex tip: oracle verified both SSH signatures; native verified both dual proofs and rejected either wrong pin",tip.len());
}
