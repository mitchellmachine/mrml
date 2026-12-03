//! Foreground, ephemeral Git signer for a newly created Windows fixture.
use mrml_crypto::{
    ML_DSA_65_PUBLIC_KEY_BYTES, ML_DSA_65_SECRET_KEY_BYTES, ML_DSA_65_SIGNATURE_BYTES,
    ed25519_public, ml_dsa_65_keygen_random, ml_dsa_65_sign_randomized,
};
use mrml_git::{ObjectKind, Repository};
use mrml_ssh::{AllowedSigningKey, ed25519_git_public_line, sign_ed25519_git};
use std::fs::{self, File, OpenOptions};
use std::io::{self, BufRead, BufReader, Read, Write};
use std::os::windows::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

type Result<T> = std::result::Result<T, &'static str>;

struct Keys {
    seed: mrml_runtime::LockedPages<32>,
    secret: mrml_runtime::LockedPages<ML_DSA_65_SECRET_KEY_BYTES>,
    public: [u8; ML_DSA_65_PUBLIC_KEY_BYTES],
}

impl Keys {
    fn identifier(&self) -> String {
        let mut hash = mrml_crypto::Sha256::new();
        hash.update(&ed25519_public(self.seed.bytes()));
        hash.update(&self.public);
        hash.finalize().iter().map(|b| format!("{b:02x}")).collect()
    }

    fn generate() -> Result<Box<Self>> {
        let mut keys = Box::new(Self {
            seed: mrml_runtime::LockedPages::new().ok_or("cannot lock key pages")?,
            secret: mrml_runtime::LockedPages::new().ok_or("cannot lock key pages")?,
            public: [0; ML_DSA_65_PUBLIC_KEY_BYTES],
        });
        mrml_runtime::fill_random(keys.seed.bytes_mut()).map_err(|_| "entropy unavailable")?;
        ml_dsa_65_keygen_random(&mut keys.public, keys.secret.bytes_mut())
            .map_err(|_| "key generation failed")?;
        Ok(keys)
    }
}

// Pin directories against renames/deletion for the lifetime of this session.
fn retain_directory(path: &Path) -> Result<File> {
    let f = OpenOptions::new()
        .read(true)
        .share_mode(3)
        .custom_flags(0x02000000 | 0x00200000)
        .open(path)
        .map_err(|_| "cannot retain directory")?;
    use std::os::windows::fs::MetadataExt;
    let m = f.metadata().map_err(|_| "metadata unavailable")?;
    if !m.is_dir() || m.file_attributes() & 0x400 != 0 {
        return Err("unsupported directory");
    }
    Ok(f)
}

struct Agent {
    repo: Repository,
    root: PathBuf,
    client: PathBuf,
    _directories: Vec<File>,
    _client_image: File,
    audit: File,
    notify: bool,
    keys: Option<Box<Keys>>,
}

impl Agent {
    fn create(root: &Path, client: &Path, notify: bool) -> Result<Self> {
        let client = client
            .canonicalize()
            .map_err(|_| "approved executable missing")?;
        let client_image = OpenOptions::new()
            .read(true)
            .share_mode(1)
            .open(&client)
            .map_err(|_| "cannot retain approved executable")?;
        // Existing repositories and key material are outside this fixture entry point.
        fs::create_dir(root).map_err(|_| "a fresh fixture directory is required")?;
        let root = std::path::absolute(root).map_err(|_| "invalid fixture path")?;
        let mut directories = Vec::new();
        for part in root.ancestors().collect::<Vec<_>>().into_iter().rev() {
            directories.push(retain_directory(part)?);
        }
        let repo = Repository::init(root.to_str().ok_or("invalid fixture path")?)
            .map_err(|_| "repository initialization failed")?;
        directories.push(retain_directory(&root.join(".git"))?);
        for ancestor in client.ancestors().skip(1) {
            directories.push(retain_directory(ancestor)?);
        }
        let audit = OpenOptions::new()
            .create_new(true)
            .write(true)
            .share_mode(1)
            .open(root.join(".git/agent-audit"))
            .map_err(|_| "audit unavailable")?;
        Ok(Self {
            repo,
            root,
            client,
            _directories: directories,
            _client_image: client_image,
            audit,
            notify,
            keys: None,
        })
    }

    fn add(&mut self) -> Result<()> {
        if self.keys.is_some() {
            return Err("already unlocked");
        }
        let keys = Keys::generate()?;
        let line = ed25519_git_public_line(&ed25519_public(keys.seed.bytes()))
            .map_err(|_| "invalid public key")?;
        let pair = keys.identifier();
        let path = self.root.join(".git").join(pair);
        fs::create_dir(&path).map_err(|_| "cannot create public identity directory")?;
        fs::write(
            path.join("allowed-signers"),
            format!("fixture@example.invalid {line}\n"),
        )
        .map_err(|_| "public key output failed")?;
        fs::write(path.join("ml-dsa.pub"), keys.public).map_err(|_| "public key output failed")?;
        self.keys = Some(keys);
        Ok(())
    }

    fn use_event(&mut self, algorithm: &str) -> Result<()> {
        writeln!(self.audit, "git-commit {algorithm} use-start")
            .and_then(|_| self.audit.sync_data())
            .map_err(|_| "audit unavailable")?;
        let delivery = if self.notify {
            if mrml_runtime::submit_git_key_notice(algorithm == "ML-DSA-65") {
                "submitted"
            } else {
                "failed"
            }
        } else {
            "disabled-for-headless-fixture"
        };
        writeln!(self.audit, "git-commit {algorithm} notice-{delivery}")
            .and_then(|_| self.audit.sync_data())
            .map_err(|_| "audit unavailable")?;
        if delivery == "failed" {
            return Err("notification submission failed");
        }
        Ok(())
    }

    fn sign(&mut self, message: &str) -> Result<String> {
        if self.keys.is_none() {
            return Err("locked");
        }
        if message.is_empty() || message.len() > 1024 || message.chars().any(char::is_control) {
            return Err("invalid commit message");
        }
        if self
            .repo
            .current_branch()
            .map_err(|_| "invalid HEAD")?
            .as_deref()
            != Some("main")
        {
            return Err("branch outside grant");
        }
        let tree = self.repo.write_tree().map_err(|_| "invalid index")?;
        let mut headers = format!("tree {tree}\n");
        if let Some(parent) = self.repo.head().map_err(|_| "invalid parent")? {
            headers.push_str(&format!("parent {parent}\n"));
        }
        let time = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|_| "invalid clock")?
            .as_secs();
        for role in ["author", "committer"] {
            headers.push_str(&format!(
                "{role} MRML Fixture <fixture@example.invalid> {time} +0000\n"
            ));
        }
        let payload = format!("{headers}\n{message}\n");
        self.use_event("Ed25519")?;
        let keys = self.keys.as_ref().ok_or("locked")?;
        let armor = sign_ed25519_git(keys.seed.bytes(), payload.as_bytes())
            .map_err(|_| "SSH signing failed")?;
        AllowedSigningKey::Ed25519(ed25519_public(keys.seed.bytes()))
            .verify_git(payload.as_bytes(), &armor)
            .map_err(|_| "SSH verification failed")?;
        let mut commit = headers;
        commit.push_str("gpgsig ");
        commit.push_str(&armor.trim_end().replace('\n', "\n "));
        commit.push_str(&format!("\n\n{message}\n"));
        self.use_event("ML-DSA-65")?;
        let keys = self.keys.as_ref().ok_or("locked")?;
        let digest = mrml_git::dual_commit_binding(commit.as_bytes());
        let mut sig = [0; ML_DSA_65_SIGNATURE_BYTES];
        ml_dsa_65_sign_randomized(
            keys.secret.bytes(),
            mrml_git::DUAL_COMMIT_DOMAIN,
            &digest,
            &mut sig,
        )
        .map_err(|_| "ML-DSA signing failed")?;
        mrml_crypto::ml_dsa_65_verify(&keys.public, mrml_git::DUAL_COMMIT_DOMAIN, &digest, &sig)
            .map_err(|_| "ML-DSA verification failed")?;
        let mut note = mrml_git::DUAL_NOTE_HEADER.to_vec();
        note.extend(sig);
        // Publish no branch until a caller has both verified objects.
        let id = self
            .repo
            .write_object(ObjectKind::Commit, commit.as_bytes())
            .map_err(|_| "commit storage failed")?;
        let proof = self
            .repo
            .write_object(ObjectKind::Blob, &note)
            .map_err(|_| "proof storage failed")?;
        writeln!(self.audit, "git-commit dual completed")
            .and_then(|_| self.audit.sync_data())
            .map_err(|_| "audit unavailable")?;
        Ok(format!("SIGNED {id} {proof} {}", keys.identifier()))
    }

    fn grant(&mut self, uses: u8) -> Result<()> {
        if self.keys.is_none() {
            return Err("locked");
        }
        if !(1..=16).contains(&uses) {
            return Err("invalid use limit");
        }
        // Only the broker-launched executable receives these fresh pipe ends.
        // No public listener, token on disk, or transferable command-line secret.
        let mut child = Command::new(&self.client)
            .arg("agent-request")
            .current_dir(&self.root)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .map_err(|_| "client launch failed")?;
        if !mrml_runtime::same_logon_child(child.id()) {
            let _ = child.kill();
            let _ = child.wait();
            return Err("client logon identity mismatch");
        }
        let result = (|| {
            let mut response = child.stdin.take().ok_or("missing client pipe")?;
            let mut requests = BufReader::new(child.stdout.take().ok_or("missing client pipe")?);
            let deadline = Instant::now() + Duration::from_secs(60);
            let (send, receive) = std::sync::mpsc::sync_channel(1);
            std::thread::spawn(move || {
                loop {
                    let mut line = String::new();
                    let result = requests.by_ref().take(1100).read_line(&mut line);
                    match result {
                        Ok(0) => break,
                        Ok(n) if n < 1100 && line.ends_with('\n') => {
                            if send.send(Ok(line)).is_err() {
                                break;
                            }
                        }
                        _ => {
                            let _ = send.send(Err("invalid client frame"));
                            break;
                        }
                    }
                }
            });
            let mut left = uses;
            for _ in 0..32 {
                let line = match receive
                    .recv_timeout(deadline.saturating_duration_since(Instant::now()))
                {
                    Ok(line) => line?,
                    Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => break,
                    Err(std::sync::mpsc::RecvTimeoutError::Timeout) => return Err("grant expired"),
                };
                let reply = match line.trim_end_matches(['\r', '\n']).strip_prefix("commit ") {
                    Some(message) if left > 0 && Instant::now() < deadline => {
                        left -= 1;
                        self.sign(message).unwrap_or_else(|e| format!("DENIED {e}"))
                    }
                    _ => "DENIED outside grant".into(),
                };
                writeln!(response, "{reply}")
                    .and_then(|_| response.flush())
                    .map_err(|_| "client disconnected")?;
            }
            Ok(())
        })();
        let _ = child.kill();
        let _ = child.wait();
        result
    }
}

fn run() -> Result<()> {
    let args: Vec<_> = std::env::args_os().skip(1).collect();
    if args.len() != 4
        || args[0] != "fixture-session"
        || !(args[3] == "--notify" || args[3] == "--headless-fixture")
    {
        return Err(
            "usage: mrml-git-session-agent fixture-session NEW-DIRECTORY APPROVED-CLIENT --notify|--headless-fixture",
        );
    }
    let mut agent = Agent::create(
        Path::new(&args[1]),
        Path::new(&args[2]),
        args[3] == "--notify",
    )?;
    println!("READY locked");
    let stdin = io::stdin();
    for line in stdin.lock().lines() {
        let line = line.map_err(|_| "owner channel closed")?;
        let result = match line.as_str() {
            "add" => agent.add(),
            "list" => {
                println!(
                    "{}",
                    if agent.keys.is_some() {
                        "loaded"
                    } else {
                        "empty"
                    }
                );
                Ok(())
            }
            "lock" | "remove" => {
                agent.keys = None;
                Ok(())
            }
            "quit" => break,
            cmd if cmd.starts_with("grant ") => cmd[6..]
                .parse::<u8>()
                .map_err(|_| "invalid use limit")
                .and_then(|n| agent.grant(n)),
            _ => Err("unknown owner command"),
        };
        match result {
            Ok(()) => println!("OK"),
            Err(e) => println!("DENIED {e}"),
        }
    }
    Ok(())
}
fn main() {
    if let Err(e) = run() {
        eprintln!("{e}");
        std::process::exit(1)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn native_logon_query_rejects_missing_peer() {
        assert!(mrml_runtime::same_logon_child(std::process::id()));
        assert!(!mrml_runtime::same_logon_child(0));
    }

    #[test]
    fn fresh_session_signs_only_while_unlocked_on_approved_branch() {
        let root = std::env::temp_dir().join(format!(
            "mrml-agent-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let client = std::env::current_exe().unwrap();
        let mut agent = Agent::create(&root, &client, false).unwrap();
        assert!(agent.sign("locked").is_err());
        agent.add().unwrap();
        assert!(agent.sign("header\ninjection").is_err());
        let result = agent.sign("authorized fixture commit").unwrap();
        let fields: Vec<_> = result.split_ascii_whitespace().collect();
        let id = agent.repo.resolve_revision(fields[1]).unwrap();
        let pubkey =
            AllowedSigningKey::Ed25519(ed25519_public(agent.keys.as_ref().unwrap().seed.bytes()));
        agent
            .repo
            .verify_commit_signature_with(id, mrml_git::GitSignatureFormat::Ssh, |data, armor| {
                pubkey
                    .verify_git(data, armor)
                    .map_err(|_| mrml_git::RepositoryError::Signing)
            })
            .unwrap();
        std::fs::write(root.join(".git/HEAD"), "ref: refs/heads/other\n").unwrap();
        assert!(agent.sign("wrong branch").is_err());
        agent.keys = None;
        assert!(agent.sign("after lock").is_err());
        drop(agent);
        std::fs::remove_dir_all(root).unwrap();
    }
}
