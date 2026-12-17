//! Offline exact-ref acceptance for an operator-owned local Git object store.
use std::{
    collections::BTreeMap,
    env, fs,
    io::{self, Read},
    path::{Path, PathBuf},
    process::{Command, Stdio},
};

const MAX_CAPTURE_BYTES: u64 = 1024 * 1024;

fn read_capture(mut input: impl Read) -> io::Result<String> {
    let mut bytes = Vec::new();
    input
        .by_ref()
        .take(MAX_CAPTURE_BYTES + 1)
        .read_to_end(&mut bytes)?;
    if bytes.len() as u64 > MAX_CAPTURE_BYTES {
        return Err(io::Error::other("ref capture exceeds 1 MiB"));
    }
    String::from_utf8(bytes).map_err(io::Error::other)
}

fn object_id(id: &str, width: usize) -> bool {
    id.len() == width
        && id
            .bytes()
            .all(|c| c.is_ascii_digit() || matches!(c, b'a'..=b'f'))
        && id.bytes().any(|c| c != b'0')
}

type Refs<'a> = BTreeMap<&'a str, &'a str>;

fn parse_capture<'a>(capture: &'a str, main: &str) -> Result<Refs<'a>, String> {
    if !matches!(main.len(), 40 | 64) || !object_id(main, main.len()) {
        return Err("expected a full lowercase main object ID".into());
    }
    if !capture.ends_with('\n') {
        return Err("expected complete LF-terminated ref rows".into());
    }
    let mut refs = BTreeMap::new();
    for row in capture.split_terminator('\n') {
        let (oid, name) = row
            .split_once(' ')
            .ok_or("expected an object ID and ref name")?;
        let direct = name.strip_suffix("^{}").unwrap_or(name);
        let ordinary = direct
            .strip_prefix("refs/heads/")
            .or_else(|| direct.strip_prefix("refs/tags/"))
            .is_some_and(|tail| {
                !tail.is_empty()
                    && tail.split('/').all(|part| {
                        !part.is_empty()
                            && !part.starts_with('.')
                            && !part.ends_with('.')
                            && !part.ends_with(".lock")
                    })
                    && !tail.contains("..")
                    && tail
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b"-_./".contains(&b))
            });
        if !object_id(oid, main.len())
            || (name != "HEAD" && !ordinary)
            || (name != direct && !direct.starts_with("refs/tags/"))
        {
            return Err(format!("unsupported ref row: {row:?}"));
        }
        if refs.insert(name, oid).is_some() {
            return Err(format!("duplicate ref row: {name}"));
        }
    }
    if refs.get("HEAD") != Some(&main) || refs.get("refs/heads/main") != Some(&main) {
        return Err(
            "HEAD and refs/heads/main must both match the independently pinned main".into(),
        );
    }
    for name in refs.keys() {
        if let Some(direct) = name.strip_suffix("^{}")
            && !refs.contains_key(direct)
        {
            return Err(format!("peeled row has no direct tag: {name}"));
        }
    }
    Ok(refs)
}

fn compare(expected: &Refs<'_>, observed: &Refs<'_>) -> Result<(), String> {
    for (name, oid) in expected {
        match observed.get(name) {
            None => return Err(format!("missing ref: {name}")),
            Some(actual) if actual != oid => {
                return Err(format!(
                    "ref differs: {name}: expected {oid}, observed {actual}"
                ));
            }
            Some(_) => {}
        }
    }
    if let Some(name) = observed.keys().find(|name| !expected.contains_key(*name)) {
        return Err(format!("unexpected ref: {name}"));
    }
    Ok(())
}

struct Git<'a> {
    exe: &'a Path,
    ssh: &'a Path,
    dir: &'a Path,
    signers: &'a Path,
}

impl Git<'_> {
    fn command(&self, args: &[&str]) -> Command {
        let mut command = Command::new(self.exe);
        command
            .env_clear()
            .envs(env::vars_os().filter(|(name, _)| {
                matches!(
                    name.to_str(),
                    Some("SystemRoot" | "WINDIR" | "TEMP" | "TMP")
                )
            }))
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env(
                "GIT_CONFIG_GLOBAL",
                if cfg!(windows) { "NUL" } else { "/dev/null" },
            )
            .env("GIT_OPTIONAL_LOCKS", "0")
            .arg("--no-lazy-fetch")
            .arg("--no-replace-objects")
            .arg("--git-dir")
            .arg(self.dir)
            .args(["-c", "gpg.format=ssh", "-c", "gpg.minTrustLevel=fully"])
            .arg("-c")
            .arg(format!("gpg.ssh.program={}", self.ssh.display()))
            .arg("-c")
            .arg(format!(
                "gpg.ssh.allowedSignersFile={}",
                self.signers.display()
            ))
            // Git selects the verifier from the signature itself. This profile admits SSH only.
            .arg("-c")
            .arg(format!(
                "gpg.openpgp.program={}/disabled",
                self.exe.display()
            ))
            .arg("-c")
            .arg(format!("gpg.x509.program={}/disabled", self.exe.display()))
            .args(args)
            .stdin(Stdio::null());
        command
    }

    fn read(&self, args: &[&str]) -> Result<String, Box<dyn std::error::Error>> {
        let mut child = self.command(args).stdout(Stdio::piped()).spawn()?;
        let stdout = read_capture(child.stdout.take().expect("piped stdout"));
        let status = child.wait()?;
        if !status.success() {
            return Err(format!("git {args:?} failed: {status}").into());
        }
        Ok(stdout?)
    }

    fn verify(&self, kind: &str, oid: &str) -> Result<(), Box<dyn std::error::Error>> {
        if !self
            .command(&[kind, oid])
            .stdout(Stdio::null())
            .status()?
            .success()
        {
            return Err(format!("{kind} refused {oid} with the supplied SSH signer policy").into());
        }
        Ok(())
    }
}

fn accept(args: &[PathBuf]) -> Result<(), Box<dyn std::error::Error>> {
    let [exe, ssh, dir, signers, main, baseline, candidate] = args else {
        return Err("usage: migration-ref-check GIT SSH_KEYGEN GIT_DIR ALLOWED_SIGNERS MAIN_ID EXPECTED_CAPTURE CANDIDATE_CAPTURE".into());
    };
    if [exe, ssh, dir, signers]
        .iter()
        .any(|path| !path.is_absolute())
    {
        return Err(
            "Git, ssh-keygen, Git directory and allowed-signers paths must be absolute".into(),
        );
    }
    let main = main.to_str().ok_or("expected a text object ID")?;
    let baseline = read_capture(fs::File::open(baseline)?)?;
    let candidate = read_capture(fs::File::open(candidate)?)?;
    let expected = parse_capture(&baseline, main)?;
    let observed = parse_capture(&candidate, main)?;
    compare(&expected, &observed)?;

    let git = Git {
        exe,
        ssh,
        dir,
        signers,
    };
    if git.read(&["symbolic-ref", "HEAD"])? != "refs/heads/main\n" {
        return Err("local HEAD must be symbolic and name refs/heads/main".into());
    }
    let local = git.read(&["show-ref", "--head", "--dereference"])?;
    compare(&expected, &parse_capture(&local, main)?)?;
    let mut commits = std::collections::BTreeSet::new();
    for (&name, &oid) in &expected {
        if name == "HEAD" || name.ends_with("^{}") {
            continue;
        }
        if let Some(&peeled) = expected.get(format!("{name}^{{}}").as_str()) {
            git.verify("verify-tag", oid)?;
            let revision = format!("{oid}^{{}}");
            if git
                .read(&["rev-parse", "--verify", &revision])?
                .strip_suffix('\n')
                != Some(peeled)
            {
                return Err(format!("local object peeling differs: {name}").into());
            }
            commits.insert(peeled);
        } else {
            commits.insert(oid);
        }
    }
    for oid in commits {
        git.verify("verify-commit", oid)?;
    }
    println!("Accepted exact local refs and SSH-signed selected objects.");
    Ok(())
}

fn main() -> std::process::ExitCode {
    match accept(
        &env::args_os()
            .skip(1)
            .map(PathBuf::from)
            .collect::<Vec<_>>(),
    ) {
        Ok(()) => std::process::ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("migration-ref-check: {error}");
            std::process::ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn capture(main: &str, tag: &str, peeled: &str) -> String {
        format!(
            "{main} HEAD\n{main} refs/heads/main\n{tag} refs/tags/release\n{peeled} refs/tags/release^{{}}\n"
        )
    }

    #[test]
    fn exact_capture_rejects_same_count_tag_changes() {
        for width in [40, 64] {
            let main = "1".repeat(width);
            let direct = "2".repeat(width);
            let replacement = "3".repeat(width);
            let first = capture(&main, &direct, &main);
            let second = capture(&main, &replacement, &main);
            let expected = parse_capture(&first, &main).unwrap();
            let observed = parse_capture(&second, &main).unwrap();
            assert_eq!(expected.len(), observed.len());
            assert!(compare(&expected, &expected).is_ok());
            assert!(
                compare(&expected, &observed)
                    .unwrap_err()
                    .contains("refs/tags/release:")
            );
            let changed_peel = capture(&main, &direct, &replacement);
            assert!(
                compare(&expected, &parse_capture(&changed_peel, &main).unwrap())
                    .unwrap_err()
                    .contains("refs/tags/release^{}:")
            );
        }
    }

    #[test]
    fn wrong_main_duplicate_or_missing_direct_tag_refuses() {
        let main = "1".repeat(40);
        let tag = "2".repeat(40);
        let valid = capture(&main, &tag, &main);
        assert!(parse_capture(&valid, &tag).is_err());
        assert!(parse_capture(&format!("{valid}{main} HEAD\n"), &main).is_err());
        assert!(
            parse_capture(
                &valid.replace(&format!("{tag} refs/tags/release\n"), ""),
                &main
            )
            .is_err()
        );
    }
}
