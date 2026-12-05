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
    let invoke = |a: &[String], dst: &Path, native: bool, args: &[&str]| {
        let mut c = Command::new(&a[if native { 0 } else { 1 }]);
        c.current_dir(dst)
            .args(args)
            .stdin(std::process::Stdio::null())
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
    if a.first().is_some_and(|arg| arg == "--proof-note-list") {
        proof_note_list(&a[1..], invoke);
        return;
    }
    if a.first().is_some_and(|arg| arg == "--linked-verification") {
        linked_verification(&a[1..], invoke);
        return;
    }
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
    let run = |native, args: &[&str]| invoke(&a, dst, native, args);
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

// Use fixture-only signed objects, explicitly provisioned public pins, and a
// disposable registered worktree. The optional stock oracle provisions the
// expected SSH log; an offline replay uses those same bytes.
fn linked_verification(
    args: &[String],
    invoke: impl Fn(&[String], &Path, bool, &[&str]) -> Output,
) {
    assert!(matches!(args.len(), 7 | 8));
    let [native, primary, linked, pins, wrong, oracle_rows, tracked] = &args[..7] else {
        unreachable!()
    };
    let primary = Path::new(primary);
    let linked = Path::new(linked);
    let common = primary.join(".git");
    let marker = fs::read_to_string(linked.join(".git")).unwrap();
    let admin = Path::new(marker.trim().strip_prefix("gitdir: ").unwrap());
    let tip = fs::read_to_string(admin.join("HEAD")).unwrap();
    let tip = tip.trim();
    let main = fs::read_to_string(common.join("refs/heads/main")).unwrap();
    let main = main.trim();
    assert!(matches!(tip.len(), 40 | 64) && main.len() == tip.len());
    assert_ne!(tip, main);

    let ssh = Path::new(pins).join("allowed-signers");
    let pq = Path::new(pins).join("ml-dsa.pub");
    let wrong_ssh = Path::new(wrong).join("allowed-signers");
    let wrong_pq = Path::new(wrong).join("ml-dsa.pub");
    let local_pin = linked.join("fixture-signers");
    let expected_pin = fs::read(&local_pin).unwrap();
    assert_eq!(fs::read(&ssh).unwrap(), expected_pin);
    let proof_ref = common.join("refs/notes/mrml-ml-dsa-65-v1");
    let proof_storage = if proof_ref.is_file() {
        proof_ref
    } else {
        common.join("packed-refs")
    };
    let stable = [
        common.join("HEAD"),
        common.join("index"),
        common.join("config"),
        common.join("refs/heads/main"),
        proof_storage.clone(),
        linked.join(".git"),
        linked.join(tracked),
        admin.join("HEAD"),
        admin.join("index"),
        admin.join("gitdir"),
    ];
    let before: Vec<_> = stable.iter().map(|path| fs::read(path).unwrap()).collect();
    let stock = args.get(7);
    let binaries = [native.clone(), stock.cloned().unwrap_or_default()];
    let run = |native, cwd: &Path, values: &[&str]| invoke(&binaries, cwd, native, values);
    let ssh_output = |id: &str| format!("valid SSH signature for commit {id}\n").into_bytes();
    assert_eq!(ok(run(true, primary, &["verify-commit", "HEAD"])), ssh_output(main));
    for id in ["HEAD", tip] {
        if stock.is_some() {
            ok(run(false, linked, &["verify-commit", id]));
        }
        assert_eq!(ok(run(true, linked, &["verify-commit", id])), ssh_output(tip));
    }

    let setting = format!("gpg.ssh.allowedSignersFile={}", ssh.display());
    let log = [
        "-c", "gpg.format=ssh", "-c", "log.showSignature=false", "-c", &setting,
        "log", "--format=%H %G? %GF", "HEAD",
    ];
    if stock.is_some() {
        let rows = ok(run(false, linked, &log));
        let text = std::str::from_utf8(&rows).unwrap();
        assert_eq!(text.lines().count(), 2);
        assert!(text.starts_with(&format!("{tip} G SHA256:")));
        assert!(text.lines().all(|line| line.contains(" G SHA256:")));
        fs::write(oracle_rows, rows).unwrap();
    }
    assert_eq!(ok(run(true, linked, &log)), fs::read(oracle_rows).unwrap());

    let dual = |all: bool, ssh: &Path, pq: &Path| {
        let mut values = vec!["verify-dual"];
        if all {
            values.push("--all");
        }
        values.extend(["HEAD", ssh.to_str().unwrap(), pq.to_str().unwrap()]);
        run(true, linked, &values)
    };
    ok(dual(false, &ssh, &pq));
    assert_eq!(
        ok(dual(true, &ssh, &pq)),
        format!("verified Ed25519 and ML-DSA-65 for 2 reachable commits at {tip}\n").into_bytes()
    );
    refuse(dual(false, &wrong_ssh, &pq));
    refuse(dual(false, &ssh, &wrong_pq));

    let wrong_pin = fs::read(wrong_ssh).unwrap();
    assert_ne!(wrong_pin, expected_pin);
    fs::write(&local_pin, wrong_pin).unwrap();
    let untrusted = run(true, linked, &["verify-commit", "HEAD"]);
    fs::write(&local_pin, &expected_pin).unwrap();
    refuse(untrusted);
    assert_eq!(ok(run(true, primary, &["verify-commit", "HEAD"])), ssh_output(main));

    let shallow = common.join("shallow");
    assert!(!shallow.exists());
    fs::write(&shallow, format!("{tip}\n")).unwrap();
    let incomplete = dual(true, &ssh, &pq);
    fs::remove_file(shallow).unwrap();
    assert!(String::from_utf8_lossy(&incomplete.stderr).contains("complete history required"));
    refuse(incomplete);

    let hidden_proof = common.join("fixture-hidden-proof-ref");
    assert!(!hidden_proof.exists());
    fs::rename(&proof_storage, &hidden_proof).unwrap();
    let missing = dual(false, &ssh, &pq);
    fs::rename(hidden_proof, &proof_storage).unwrap();
    refuse(missing);

    let public = run(true, linked, &[
        "verify-mrml", "--mirrors", main, tip, "main", "missing-mailbox", "missing-ssh-pin",
        "missing-commit-pin", "missing-log-pin", "unused-store-a", "unused-store-b",
    ]);
    assert!(String::from_utf8_lossy(&public.stderr).contains("requires an authorized fresh Tor stream"));
    refuse(public);
    assert!(!linked.join("unused-store-a").exists());
    assert!(!linked.join("unused-store-b").exists());
    for (path, bytes) in stable.iter().zip(before) {
        assert_eq!(fs::read(path).unwrap(), bytes);
    }
    assert!(!admin.join("index.lock").exists());
    assert!(!common.join("index.lock").exists());
    println!("PASS {}-hex linked SSH and dual verification, independent pins, shared proof and shallow refusals, mirror gate and unchanged repository", tip.len());
}

// Pass NATIVE REPO COMMIT UNANNOTATED_COMMIT EXPECTED [STOCK]. The Windows
// oracle records the exact stdout for replay on a host without stock Git.
fn proof_note_list(
    args: &[String],
    invoke: impl Fn(&[String], &Path, bool, &[&str]) -> Output,
) {
    assert!(matches!(args.len(), 5 | 6));
    let [native, repo, commit, unannotated, expected] = &args[..5] else {
        unreachable!()
    };
    assert!(matches!(commit.len(), 40 | 64) && unannotated.len() == commit.len());
    let repo = Path::new(repo);
    let admin = repo.join(".git");
    let notes = admin.join("refs/notes/mrml-ml-dsa-65-v1");
    let ref_file = if notes.is_file() { notes } else { admin.join("packed-refs") };
    let before = [admin.join("HEAD"), admin.join("index"), admin.join("config"), ref_file]
        .map(|path| {
            let bytes = fs::read(&path).unwrap();
            (path, bytes)
        });
    let stock = args.get(5);
    let binaries = [native.clone(), stock.cloned().unwrap_or_default()];
    let run = |native, values: &[&str]| invoke(&binaries, repo, native, values);
    let short = "--ref=mrml-ml-dsa-65-v1";
    let full = "--ref=refs/notes/mrml-ml-dsa-65-v1";
    if stock.is_some() {
        let answer = ok(run(false, &["notes", short, "list", commit]));
        let id = answer.strip_suffix(b"\n").unwrap();
        assert_eq!(id.len(), commit.len());
        assert!(id.iter().all(u8::is_ascii_hexdigit));
        assert_eq!(ok(run(false, &["notes", full, "list", commit])), answer);
        refuse(run(false, &["notes", short, "list", unannotated]));
        fs::write(expected, answer).unwrap();
    }
    let answer = fs::read(expected).unwrap();
    for reference in [short, full] {
        assert_eq!(ok(run(true, &["notes", reference, "list", commit])), answer);
    }
    refuse(run(true, &["notes", short, "list", unannotated]));
    refuse(run(true, &["notes", short, "list", &"1".repeat(commit.len())]));
    refuse(run(true, &["notes", short, "list", "HEAD"]));
    refuse(run(true, &["notes", "--ref=notes", "list", commit]));
    refuse(run(true, &["notes", short, "list"]));
    for (path, bytes) in before {
        assert_eq!(fs::read(path).unwrap(), bytes);
    }
    assert!(!admin.join("index.lock").exists());
    println!("PASS {}-hex exact proof note ID, bounded refusals and unchanged repository", commit.len());
}
