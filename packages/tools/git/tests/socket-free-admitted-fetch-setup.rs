//! Standalone setup for the socket-free DNS-family Git fetch fixture.

use std::env;
use std::fs;
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode, Stdio};

const LIMIT: usize = 64 * 1024;
const HAVE: &str = "99d0eacf5591b96a27aa827b9cbe206120bbb79cf6dd379d89e68e99a825343e";
const TIP: &str = "20108ae5eacb9a5fe378203f058a1128b4be24b3e23452fc19a8a15d72b8f023";
const NOT_BEFORE: &str = "20261206000000Z";
const NOT_AFTER: &str = "20261209000000Z";
const FIXTURE_TIME: &str = "1796644800";
const TLS_FILES: &[&str] = &[
    "server.key",
    "root.key",
    "ca.der",
    "ca.pem",
    "server.pem",
    "root.srl",
    "leaf.csr",
    "leaf.ext",
    "openssl.cnf",
];

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("Socket-free Git fixture setup: {error}");
            ExitCode::FAILURE
        }
    }
}

fn run() -> io::Result<()> {
    let mut args: Vec<_> = env::args_os().skip(1).map(PathBuf::from).collect();
    let joined = args.last().is_some_and(|arg| arg.as_os_str() == "--joined-readback");
    if joined && !cfg!(target_os = "linux") {
        return Err(io::Error::other("joined readback uses the Linux fixture"));
    }
    let initial = joined || args.last().is_some_and(|arg| arg.as_os_str() == "--initial");
    if initial {
        args.pop();
    }
    let Ok([git, openssl, fixture, parent]): Result<[PathBuf; 4], _> = args.try_into() else {
        return Err(io::Error::other(
            "expected absolute paths to stock Git, OpenSSL 3.5+, the fixture binary, and a private scratch parent, with optional --initial or --joined-readback",
        ));
    };
    for tool in [&git, &openssl, &fixture] {
        if !tool.is_absolute() || !tool.is_file() {
            return Err(io::Error::other(
                "tool paths must name existing absolute files",
            ));
        }
    }
    if !parent.is_absolute() || !parent.is_dir() {
        return Err(io::Error::other(
            "a private absolute scratch parent is required",
        ));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if fs::metadata(&parent)?.permissions().mode() & 0o077 != 0 {
            return Err(io::Error::other("scratch parent must be owner-only"));
        }
    }

    let work = parent.join(format!("socket-free-git-{}", std::process::id()));
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        fs::DirBuilder::new().mode(0o700).create(&work)?;
    }
    #[cfg(not(unix))]
    fs::create_dir(&work)?;
    let repo = work.join("stock");
    fs::create_dir(&repo)?;
    let transcript = work.join(if initial {
        "initial-transcript"
    } else {
        "transcript"
    });
    fs::create_dir(&transcript)?;
    let config = work.join("empty-git-config");
    fs::write(&config, b"")?;
    capture(&git, &repo, &config, &transcript, initial)?;

    let (positive_mode, mismatch_mode) = if initial {
        ("--dns-family-initial", "--dns-family-initial-mismatch")
    } else {
        ("--dns-family", "--dns-family-mismatch")
    };

    let tls = work.join("tls");
    fs::create_dir(&tls)?;
    let positive = (|| {
        generate_tls(&openssl, &tls)?;
        run_fixture(&fixture, &transcript, &tls, positive_mode, joined)
    })();
    remove_tls(&tls)?;
    positive?;

    let empty = work.join("empty-tls");
    fs::create_dir(&empty)?;
    run_fixture(&fixture, &transcript, &empty, mismatch_mode, joined)?;
    println!("Public stock Git transcript: {}", transcript.display());
    Ok(())
}

fn stock(
    git: &Path,
    repo: &Path,
    config: &Path,
    args: &[&str],
    input: Option<&[u8]>,
) -> io::Result<Vec<u8>> {
    let mut command = Command::new(git);
    for (name, _) in env::vars_os() {
        if name
            .to_string_lossy()
            .to_ascii_uppercase()
            .starts_with("GIT_")
        {
            command.env_remove(name);
        }
    }
    let mut child = command
        .current_dir(repo)
        .args(args)
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_CONFIG_GLOBAL", config)
        .env("GIT_ALLOW_PROTOCOL", "")
        .env("GIT_PROTOCOL", "version=2")
        .env("GIT_AUTHOR_NAME", "Fixture")
        .env("GIT_COMMITTER_NAME", "Fixture")
        .env("GIT_AUTHOR_EMAIL", "fixture@example.invalid")
        .env("GIT_COMMITTER_EMAIL", "fixture@example.invalid")
        .env("GIT_AUTHOR_DATE", "1577880000 +0000")
        .env("GIT_COMMITTER_DATE", "1577880000 +0000")
        .stdin(if input.is_some() {
            Stdio::piped()
        } else {
            Stdio::null()
        })
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()?;
    let read = (|| {
        if let Some(input) = input {
            child
                .stdin
                .take()
                .ok_or_else(|| io::Error::other("missing Git stdin"))?
                .write_all(input)?;
        }
        let mut bytes = Vec::new();
        child
            .stdout
            .take()
            .ok_or_else(|| io::Error::other("missing Git stdout"))?
            .take(LIMIT as u64)
            .read_to_end(&mut bytes)?;
        if bytes.len() == LIMIT {
            return Err(io::Error::other(
                "stock Git output exceeded the fixture limit",
            ));
        }
        Ok(bytes)
    })();
    if read.is_err() {
        let _ = child.kill();
    }
    let status = child.wait()?;
    let bytes = read?;
    if !status.success() {
        return Err(io::Error::other(format!(
            "stock Git command failed: {}",
            args[0]
        )));
    }
    Ok(bytes)
}

fn oid(bytes: &[u8]) -> io::Result<&str> {
    let id = std::str::from_utf8(bytes)
        .map_err(io::Error::other)?
        .strip_suffix('\n')
        .filter(|id| id.len() == 64 && id.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')))
        .ok_or_else(|| io::Error::other("expected a stock SHA-256 object ID"))?;
    Ok(id)
}

fn request(command: &str, arguments: &[&str]) -> Vec<u8> {
    fn packet(out: &mut Vec<u8>, line: &str) {
        out.extend_from_slice(format!("{:04x}{line}", line.len() + 4).as_bytes());
    }

    let mut bytes = Vec::new();
    packet(&mut bytes, &format!("command={command}\n"));
    packet(&mut bytes, "object-format=sha256\n");
    bytes.extend_from_slice(b"0001");
    for line in arguments {
        packet(&mut bytes, line);
    }
    bytes.extend_from_slice(b"0000");
    bytes
}

fn capture(
    git: &Path,
    repo: &Path,
    config: &Path,
    transcript: &Path,
    initial: bool,
) -> io::Result<()> {
    let git = |args: &[&str], input: Option<&[u8]>| stock(git, repo, config, args, input);
    git(
        &[
            "init",
            "--quiet",
            "--template=",
            "--object-format=sha256",
            "--initial-branch=main",
        ],
        None,
    )?;
    let mut parent = None;
    for (message, expected) in [("original", HAVE), ("updated", TIP)] {
        let blob = git(
            &["hash-object", "-w", "--stdin"],
            Some(format!("{message}\n").as_bytes()),
        )?;
        let entry = format!("100644 blob {}\tfixture.txt\n", oid(&blob)?);
        let tree = git(&["mktree"], Some(entry.as_bytes()))?;
        let mut commit = vec!["commit-tree", "--no-gpg-sign", oid(&tree)?, "-m", message];
        if let Some(parent) = parent {
            commit.extend(["-p", parent]);
        }
        if oid(&git(&commit, None)?)? != expected {
            return Err(io::Error::other("stock commit recipe changed"));
        }
        parent = Some(expected);
    }
    git(&["update-ref", "refs/heads/main", TIP], None)?;

    let ls = request(
        "ls-refs",
        &[
            "peel\n",
            "symrefs\n",
            "unborn\n",
            "ref-prefix HEAD\n",
            "ref-prefix refs/heads/\n",
            "ref-prefix refs/tags/\n",
        ],
    );
    let want = format!("want {TIP}\n");
    let have = format!("have {HAVE}\n");
    let mut fetch_lines = vec![want.as_str()];
    if !initial {
        fetch_lines.push(&have);
    }
    fetch_lines.extend(["done\n", "ofs-delta\n"]);
    let fetch = request("fetch", &fetch_lines);
    let exclude = format!("^{HAVE}");
    let mut history = vec![TIP];
    if !initial {
        history.push(&exclude);
    }
    let mut objects = vec!["rev-list", "--objects", "--no-object-names"];
    objects.extend_from_slice(&history);
    let mut commits = vec!["rev-list"];
    commits.extend_from_slice(&history);
    let upload = ["upload-pack", "--stateless-rpc", "."];
    let files = [
        ("head.txt", git(&["symbolic-ref", "HEAD"], None)?),
        ("tip.txt", git(&["rev-parse", "HEAD"], None)?),
        (
            "refs.txt",
            git(
                &[
                    "for-each-ref",
                    "--format=%(refname) %(objectname)",
                    "refs/heads/",
                    "refs/tags/",
                ],
                None,
            )?,
        ),
        (
            "advertisement.pkt",
            git(
                &["upload-pack", "--stateless-rpc", "--advertise-refs", "."],
                None,
            )?,
        ),
        ("ls-refs-response.pkt", git(&upload, Some(&ls))?),
        ("ls-refs-request.pkt", ls),
        ("fetch-response.pkt", git(&upload, Some(&fetch))?),
        ("fetch-request.pkt", fetch),
        ("objects.txt", git(&objects, None)?),
        ("commits.txt", git(&commits, None)?),
    ];
    for (name, contents) in files {
        fs::write(transcript.join(name), contents)?;
    }
    fs::write(
        transcript.join(format!("{TIP}.commit")),
        git(&["cat-file", "commit", TIP], None)?,
    )?;
    if initial {
        fs::write(
            transcript.join(format!("{HAVE}.commit")),
            git(&["cat-file", "commit", HAVE], None)?,
        )?;
        fs::write(
            transcript.join("tip-file.bin"),
            git(&["cat-file", "blob", "HEAD:fixture.txt"], None)?,
        )?;
        fs::write(
            transcript.join("tip-tree.txt"),
            git(&["rev-parse", "HEAD^{tree}"], None)?,
        )?;
    } else {
        fs::write(
            transcript.join("have.txt"),
            git(&["rev-parse", "HEAD^"], None)?,
        )?;
    }
    Ok(())
}

fn generate_tls(openssl: &Path, tls: &Path) -> io::Result<()> {
    use std::io::ErrorKind;

    let config = tls.join("openssl.cnf");
    fs::write(&config, b"[req]\ndistinguished_name=dn\n[dn]\n")?;
    fs::write(
        tls.join("leaf.ext"),
        concat!(
            "basicConstraints=critical,CA:FALSE\n",
            "keyUsage=critical,digitalSignature\n",
            "extendedKeyUsage=serverAuth\n",
            "subjectAltName=DNS:git-fixture.invalid\n",
            "subjectKeyIdentifier=hash\n",
            "authorityKeyIdentifier=keyid\n",
        ),
    )?;
    let ssl = |label, args: &[&str]| -> io::Result<()> {
        let status = Command::new(openssl)
            .current_dir(tls)
            .env("OPENSSL_CONF", &config)
            .env_remove("OPENSSL_CONF_INCLUDE")
            .env_remove("OPENSSL_MODULES")
            .env_remove("OPENSSL_ENGINES")
            .env_remove("RANDFILE")
            .args(args)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()?;
        if status.success() {
            Ok(())
        } else {
            Err(io::Error::other(format!("OpenSSL {label} failed")))
        }
    };
    ssl(
        "root generation",
        &[
            "req",
            "-x509",
            "-newkey",
            "rsa:2048",
            "-noenc",
            "-sha256",
            "-not_before",
            NOT_BEFORE,
            "-not_after",
            NOT_AFTER,
            "-subj",
            "/CN=MRML Offline Git Fixture Root",
            "-addext",
            "basicConstraints=critical,CA:TRUE,pathlen:0",
            "-addext",
            "keyUsage=critical,keyCertSign,cRLSign",
            "-addext",
            "subjectKeyIdentifier=hash",
            "-keyout",
            "root.key",
            "-out",
            "ca.pem",
        ],
    )?;
    ssl(
        "leaf request",
        &[
            "req",
            "-new",
            "-newkey",
            "rsa:2048",
            "-noenc",
            "-sha256",
            "-subj",
            "/CN=git-fixture.invalid",
            "-keyout",
            "server.key",
            "-out",
            "leaf.csr",
        ],
    )?;
    ssl(
        "leaf issuance",
        &[
            "x509",
            "-req",
            "-in",
            "leaf.csr",
            "-CA",
            "ca.pem",
            "-CAkey",
            "root.key",
            "-CAserial",
            "root.srl",
            "-CAcreateserial",
            "-sha256",
            "-not_before",
            NOT_BEFORE,
            "-not_after",
            NOT_AFTER,
            "-extfile",
            "leaf.ext",
            "-out",
            "server.pem",
        ],
    )?;
    fs::remove_file(tls.join("root.key"))?;
    ssl(
        "root DER conversion",
        &["x509", "-in", "ca.pem", "-outform", "DER", "-out", "ca.der"],
    )?;
    ssl(
        "offline chain check",
        &[
            "verify",
            "-no-CApath",
            "-no-CAstore",
            "-CAfile",
            "ca.pem",
            "-attime",
            FIXTURE_TIME,
            "-purpose",
            "sslserver",
            "-verify_hostname",
            "git-fixture.invalid",
            "server.pem",
        ],
    )?;
    for name in ["server.key", "server.pem", "ca.pem", "ca.der"] {
        let metadata = fs::symlink_metadata(tls.join(name))?;
        if !metadata.is_file() || metadata.len() == 0 || metadata.len() >= LIMIT as u64 {
            return Err(io::Error::new(
                ErrorKind::InvalidData,
                "invalid generated TLS fixture size",
            ));
        }
    }
    Ok(())
}

fn remove_tls(tls: &Path) -> io::Result<()> {
    let mut error = None;
    for name in TLS_FILES {
        match fs::remove_file(tls.join(name)) {
            Ok(()) => {}
            Err(err) if err.kind() == io::ErrorKind::NotFound => {}
            Err(err) => {
                error.get_or_insert(err);
            }
        }
    }
    let removed = fs::remove_dir(tls);
    if let Some(err) = error {
        Err(err)
    } else {
        removed
    }
}

fn run_fixture(
    fixture: &Path,
    transcript: &Path,
    tls: &Path,
    mode: &str,
    joined: bool,
) -> io::Result<()> {
    let mut command = Command::new(fixture);
    if joined {
        command
            .args(["--exact", "joined_readback", "--ignored", "--nocapture"])
            .env("MRML_TOR_READBACK_TRANSCRIPT", transcript)
            .env("MRML_TOR_READBACK_TLS", tls)
            .env("MRML_TOR_READBACK_CASE", mode);
    } else {
        command.arg(transcript).arg(tls).arg(mode);
    }
    let status = command.stdin(Stdio::null()).status()?;
    if status.success() {
        Ok(())
    } else {
        Err(io::Error::other(format!("fixture {mode} failed")))
    }
}
