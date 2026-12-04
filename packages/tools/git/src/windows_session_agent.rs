//! Foreground, ephemeral Git signer for a newly created Windows fixture.
use mrml_crypto::{
    ML_DSA_65_PUBLIC_KEY_BYTES, ML_DSA_65_SECRET_KEY_BYTES, ML_DSA_65_SIGNATURE_BYTES,
    ed25519_public, ml_dsa_65_keygen, ml_dsa_65_keygen_random, ml_dsa_65_sign_randomized,
};
use mrml_git::{ObjectFormat, ObjectId, ObjectKind, Repository};
use mrml_ssh::{AllowedSigningKey, ed25519_git_public_line, sign_ed25519_git};
use std::fs::{self, File, OpenOptions};
use std::io::{self, BufRead, BufReader, Read, Write};
use std::os::windows::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex};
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

    fn from_seeds(seeds: &mrml_runtime::LockedPages<64>) -> Result<Box<Self>> {
        let mut keys = Box::new(Self {
            seed: mrml_runtime::LockedPages::new().ok_or("cannot lock key pages")?,
            secret: mrml_runtime::LockedPages::new().ok_or("cannot lock key pages")?,
            public: [0; ML_DSA_65_PUBLIC_KEY_BYTES],
        });
        keys.seed.bytes_mut().copy_from_slice(&seeds.bytes()[..32]);
        ml_dsa_65_keygen(
            seeds.bytes()[32..]
                .try_into()
                .map_err(|_| "invalid seeds")?,
            &mut keys.public,
            keys.secret.bytes_mut(),
        )
        .map_err(|_| "key generation failed")?;
        Ok(keys)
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

struct ProofReservation {
    file: File,
    published: bool,
}

impl Drop for ProofReservation {
    fn drop(&mut self) {
        use std::os::windows::io::AsRawHandle;
        if !self.published {
            // On cleanup failure leave a blocking lock. Never unlink by name.
            mrml_runtime::discard_git_reservation(self.file.as_raw_handle() as usize);
        }
    }
}

// Each key operation and the final ref activation hold this gate individually.
// Retirement closes it before waiting for the longer-lived Agent lock.
#[derive(Default)]
struct SigningAuthority(Mutex<bool>);
impl SigningAuthority {
    fn enter(&self) -> Result<std::sync::MutexGuard<'_, bool>> {
        let guard = self.0.lock().map_err(|_| "authority unavailable")?;
        if *guard {
            return Err("grant retired");
        }
        Ok(guard)
    }
    fn close(&self) {
        *self.0.lock().unwrap_or_else(|p| p.into_inner()) = true;
    }
}

struct Agent {
    authority: Arc<SigningAuthority>,
    #[cfg(test)]
    before_step: Option<Box<dyn FnMut(&str) + Send>>,
    retired: bool,
    linked_fixture: bool,
    repo: Repository,
    proof_notes: std::collections::BTreeMap<ObjectId, ObjectId>,
    notes_tip: Option<ObjectId>,
    root: PathBuf,
    client: PathBuf,
    _directories: Vec<File>,
    _client_image: File,
    image_pinned_at: u64,
    audit: File,
    notify: bool,
    keys: Option<Box<Keys>>,
    generation: u64,
    readers: Arc<()>,
}

impl Agent {
    fn create(root: &Path, client: &Path, notify: bool, format: ObjectFormat) -> Result<Self> {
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
        let repo =
            Repository::init_with_format(root.to_str().ok_or("invalid fixture path")?, format)
                .map_err(|_| "repository initialization failed")?;
        directories.push(retain_directory(&root.join(".git"))?);
        let refs = root.join(".git/refs");
        directories.push(retain_directory(&refs)?);
        let notes = refs.join("notes");
        fs::create_dir(&notes).map_err(|_| "cannot create fixture notes directory")?;
        directories.push(retain_directory(&notes)?);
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
            authority: Default::default(),
            #[cfg(test)]
            before_step: None,
            retired: false,
            linked_fixture: false,
            repo,
            proof_notes: Default::default(),
            notes_tip: None,
            root,
            client,
            _directories: directories,
            _client_image: client_image,
            image_pinned_at: u64::try_from(
                SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .map_err(|_| "invalid clock")?
                    .as_nanos()
                    / 100
                    + 116444736000000000,
            )
            .map_err(|_| "invalid clock")?,
            audit,
            notify,
            keys: None,
            generation: 0,
            readers: Arc::new(()),
        })
    }

    fn add(&mut self) -> Result<()> {
        if self.retired {
            return Err("session retired");
        }
        if self.keys.is_some() {
            return Err("already unlocked");
        }
        self.activate(Keys::generate()?)
    }

    fn activate(&mut self, keys: Box<Keys>) -> Result<()> {
        let line = ed25519_git_public_line(&ed25519_public(keys.seed.bytes()))
            .map_err(|_| "invalid public key")?;
        let pair = keys.identifier();
        let path = self.root.join(".git").join(pair);
        if path.exists() {
            let _dir = retain_directory(&path)?;
            if fs::read(path.join("allowed-signers")).ok().as_deref()
                != Some(format!("fixture@example.invalid {line}\n").as_bytes())
                || fs::read(path.join("ml-dsa.pub")).ok().as_deref() != Some(&keys.public[..])
            {
                return Err("public identity mismatch");
            }
            self.keys = Some(keys);
            return Ok(());
        }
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

    fn protected(
        &mut self,
        existing: Option<&str>,
        factor: &mrml_runtime::LockedPages<32>,
    ) -> Result<String> {
        if self.retired {
            return Err("session retired");
        }
        if self.keys.is_some() {
            return Err("already unlocked");
        }
        let mut seeds = mrml_runtime::LockedPages::new().ok_or("cannot lock key pages")?;
        if let Some(id) = existing {
            mrml_runtime::unlock_git_fixture(id, factor, &mut seeds)
                .ok_or("identity unavailable")?;
        } else {
            mrml_runtime::fill_random(seeds.bytes_mut()).map_err(|_| "entropy unavailable")?;
        }
        let keys = Keys::from_seeds(&seeds)?;
        let id = keys.identifier();
        if let Some(expected) = existing {
            if id != expected {
                return Err("public identity mismatch");
            }
        } else {
            mrml_runtime::seal_git_fixture(&id, &seeds, factor)
                .ok_or("identity enrollment failed")?;
        }
        if let Err(e) = self.activate(keys) {
            if existing.is_none() {
                let _ = mrml_runtime::forget_git_fixture(&id);
            }
            return Err(e);
        }
        Ok(id)
    }
    fn begin_use(&mut self, operation: &str, algorithm: &str) -> Result<()> {
        writeln!(self.audit, "{operation} {algorithm} use-start")
            .and_then(|_| self.audit.sync_data())
            .map_err(|_| "audit unavailable")?;
        Ok(())
    }

    fn notify_use(&mut self, operation: &str, algorithm: &str) -> Result<()> {
        let delivery = if self.notify {
            if mrml_runtime::submit_git_key_notice(algorithm == "ML-DSA-65") {
                "submitted"
            } else {
                "failed"
            }
        } else {
            "disabled-for-headless-fixture"
        };
        writeln!(self.audit, "{operation} {algorithm} notice-{delivery}")
            .and_then(|_| self.audit.sync_data())
            .map_err(|_| "audit unavailable")?;
        if delivery == "failed" {
            return Err("notification submission failed");
        }
        Ok(())
    }

    fn attest_mailbox(&mut self, range: &str) -> Result<()> {
        let (base, tip) = range.split_once(' ').ok_or("expected base and tip")?;
        let fmt = self.repo.object_format();
        let base = ObjectId::parse_for(fmt, base).ok_or("invalid exact base")?;
        let tip = ObjectId::parse_for(fmt, tip).ok_or("invalid exact tip")?;
        let keys = self.keys.as_ref().ok_or("locked")?;
        let ssh = AllowedSigningKey::Ed25519(ed25519_public(keys.seed.bytes()));
        let body = mrml_git::mailbox::prepare(&self.repo, base, tip, &ssh, &keys.public)?;
        let digest = mrml_git::mailbox::binding(&body);
        self.begin_use("git-mailbox", "ML-DSA-65")?;
        let keys = self.keys.as_ref().ok_or("locked")?;
        let mut sig = [0; ML_DSA_65_SIGNATURE_BYTES];
        let attempt = ml_dsa_65_sign_randomized(
            keys.secret.bytes(),
            mrml_git::mailbox::DOMAIN,
            &digest,
            &mut sig,
        );
        self.notify_use("git-mailbox", "ML-DSA-65")?;
        let keys = self.keys.as_ref().ok_or("locked")?;
        attempt.map_err(|_| "mailbox signing failed")?;
        mrml_git::mailbox::seal(&body, &sig, &keys.public)?;
        let path = self
            .root
            .join(".git")
            .join(format!("mailbox-{base}-{tip}.sig"));
        let mut file = OpenOptions::new()
            .create_new(true)
            .write(true)
            .open(path)
            .map_err(|_| "cannot create mailbox attestation")?;
        file.write_all(&sig)
            .and_then(|_| file.sync_all())
            .map_err(|_| "attestation write failed")
    }
    fn sign(&mut self, message: &str) -> Result<String> {
        if self.keys.is_none() {
            return Err("locked");
        }
        if message.is_empty() || message.len() > 1024 || message.chars().any(char::is_control) {
            return Err("invalid commit message");
        }
        let (tree, parent) = if self.linked_fixture {
            let checkout = self.root.with_extension("linked");
            let (tree, parent) = Repository::linked_signing_snapshot(
                checkout.to_str().ok_or("invalid linked path")?,
                &self.repo.git_dir,
                "fixture-linked",
            )
            .map_err(|_| "linked checkout outside grant or unavailable")?;
            (tree, Some(parent))
        } else {
            if self
                .repo
                .current_branch()
                .map_err(|_| "invalid HEAD")?
                .as_deref()
                != Some("main")
            {
                return Err("branch outside grant");
            }
            (
                self.repo.write_tree().map_err(|_| "invalid index")?,
                self.repo.head().map_err(|_| "invalid parent")?,
            )
        };
        let mut headers = format!("tree {tree}\n");
        if let Some(parent) = parent {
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
        let reservation = self.reserve_proof()?;
        let payload = format!("{headers}\n{message}\n");
        let authority = self.authority.clone();
        #[cfg(test)]
        if let Some(hook) = &mut self.before_step {
            hook("Ed25519");
        }
        let ed_step = authority.enter()?;
        self.begin_use("git-commit", "Ed25519")?;
        let keys = self.keys.as_ref().ok_or("locked")?;
        let attempt = sign_ed25519_git(keys.seed.bytes(), payload.as_bytes());
        let result = (|| {
            self.notify_use("git-commit", "Ed25519")?;
            let keys = self.keys.as_ref().ok_or("locked")?;
            let armor = attempt.map_err(|_| "SSH signing failed")?;
            AllowedSigningKey::Ed25519(ed25519_public(keys.seed.bytes()))
                .verify_git(payload.as_bytes(), &armor)
                .map_err(|_| "SSH verification failed")?;
            drop(ed_step);
            let mut commit = headers;
            commit.push_str(match self.repo.object_format() {
                ObjectFormat::Sha1 => "gpgsig ",
                ObjectFormat::Sha256 => "gpgsig-sha256 ",
            });
            commit.push_str(&armor.trim_end().replace('\n', "\n "));
            commit.push_str(&format!("\n\n{message}\n"));
            #[cfg(test)]
            if let Some(hook) = &mut self.before_step {
                hook("ML-DSA-65");
            }
            let pq_step = authority.enter()?;
            self.begin_use("git-commit", "ML-DSA-65")?;
            let keys = self.keys.as_ref().ok_or("locked")?;
            let digest = mrml_git::dual_commit_binding(commit.as_bytes());
            let mut sig = [0; ML_DSA_65_SIGNATURE_BYTES];
            let attempt = ml_dsa_65_sign_randomized(
                keys.secret.bytes(),
                mrml_git::DUAL_COMMIT_DOMAIN,
                &digest,
                &mut sig,
            );
            self.notify_use("git-commit", "ML-DSA-65")?;
            let keys = self.keys.as_ref().ok_or("locked")?;
            attempt.map_err(|_| "ML-DSA signing failed")?;
            mrml_crypto::ml_dsa_65_verify(
                &keys.public,
                mrml_git::DUAL_COMMIT_DOMAIN,
                &digest,
                &sig,
            )
            .map_err(|_| "ML-DSA verification failed")?;
            let pair = keys.identifier();
            drop(pq_step);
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
            self.record_proof(reservation, id, proof, time)?;
            Ok(format!("SIGNED {id} {proof} {pair}"))
        })();
        let outcome = if result.is_ok() {
            "dual completed"
        } else {
            "failed after key access"
        };
        writeln!(self.audit, "git-commit {outcome}")
            .and_then(|_| self.audit.sync_data())
            .map_err(|_| "audit unavailable")?;
        result
    }

    /// Maintain the Git notes history of this newly created fixture. Reject any
    /// concurrent writer's history instead of silently replacing its notes.
    fn reserve_proof(&self) -> Result<ProofReservation> {
        if self.proof_notes.len() >= 4096 {
            return Err("duplicate proof or fixture notes limit");
        }
        let git = self.root.join(".git");
        let dest = git.join("refs/notes/mrml-ml-dsa-65-v1");
        let lock = dest.with_extension("lock");
        let file = OpenOptions::new()
            .write(true)
            .access_mode(0x40000000 | 0x00010000) // GENERIC_WRITE | DELETE
            .create_new(true)
            .share_mode(0)
            .open(&lock)
            .map_err(|_| "proof ref locked")?;
        let reservation = ProofReservation {
            file,
            published: false,
        };
        if git
            .join("packed-refs")
            .try_exists()
            .map_err(|_| "cannot inspect packed refs")?
        {
            return Err("packed fixture refs are unsupported");
        }
        match OpenOptions::new()
            .read(true)
            .custom_flags(0x00200000)
            .open(&dest)
        {
            Ok(current) => {
                use std::os::windows::fs::MetadataExt;
                let meta = current.metadata().map_err(|_| "cannot read proof ref")?;
                if !meta.is_file() || meta.file_attributes() & 0x400 != 0 {
                    return Err("invalid proof ref");
                }
                let expected = self.notes_tip.ok_or("unexpected proof ref")?;
                let mut bytes = Vec::new();
                current
                    .take(66)
                    .read_to_end(&mut bytes)
                    .map_err(|_| "cannot read proof ref")?;
                if bytes != format!("{expected}\n").as_bytes() {
                    return Err("stale proof ref");
                }
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound && self.notes_tip.is_none() => {}
            Err(_) => return Err("missing or unreadable proof ref"),
        }
        Ok(reservation)
    }

    fn record_proof(
        &mut self,
        mut reservation: ProofReservation,
        commit: ObjectId,
        proof: ObjectId,
        time: u64,
    ) -> Result<()> {
        use std::os::windows::{ffi::OsStrExt, io::AsRawHandle};
        if self.proof_notes.contains_key(&commit) {
            return Err("duplicate proof");
        }
        let mut entries = self.proof_notes.clone();
        entries.insert(commit, proof);
        let mut tree = Vec::new();
        for (target, note) in &entries {
            tree.extend_from_slice(format!("100644 {target}\0").as_bytes());
            tree.extend_from_slice(note.as_bytes());
        }
        let tree = self
            .repo
            .write_object(ObjectKind::Tree, &tree)
            .map_err(|_| "notes tree storage failed")?;
        let mut contents = format!("tree {tree}\n");
        if let Some(parent) = self.notes_tip {
            contents.push_str(&format!("parent {parent}\n"));
        }
        for role in ["author", "committer"] {
            contents.push_str(&format!(
                "{role} MRML Fixture <fixture@example.invalid> {time} +0000\n"
            ));
        }
        contents.push_str("\nRecord dual commit proof\n");
        let tip = self
            .repo
            .write_object(ObjectKind::Commit, contents.as_bytes())
            .map_err(|_| "notes commit storage failed")?;
        writeln!(reservation.file, "{tip}")
            .and_then(|_| reservation.file.sync_all())
            .map_err(|_| "notes ref write failed")?;
        let dest = self.root.join(".git/refs/notes/mrml-ml-dsa-65-v1");
        let wide: Vec<u16> = dest.as_os_str().encode_wide().collect();
        #[cfg(test)]
        if let Some(hook) = &mut self.before_step {
            hook("publish");
        }
        let _publication = self.authority.enter()?;
        if !mrml_runtime::publish_git_reservation(reservation.file.as_raw_handle() as usize, &wide)
        {
            return Err("notes ref activation failed");
        }
        reservation.published = true;
        self.notes_tip = Some(tip);
        self.proof_notes.insert(commit, proof);
        Ok(())
    }
    // Terminal for this broker instance, including when audit I/O fails.
    fn retire(&mut self) -> Result<()> {
        self.authority.close();
        if self.retired {
            return Ok(());
        }
        self.retired = true;
        self.keys = None;
        self.revoke(true)
    }

    fn revoke(&mut self, lock: bool) -> Result<()> {
        self.generation = self
            .generation
            .checked_add(1)
            .ok_or("grant generation exhausted")?;
        if lock {
            self.keys = None;
        }
        writeln!(
            self.audit,
            "git-commit grants {}",
            if lock { "locked" } else { "revoked" }
        )
        .and_then(|_| self.audit.sync_data())
        .map_err(|_| "audit unavailable")
    }

    fn sign_granted(&mut self, generation: u64, message: &str) -> Result<String> {
        if generation != self.generation {
            return Err("grant revoked");
        }
        self.sign(message)
    }

    fn attach(agent: &Arc<Mutex<Self>>, pid: u32, uses: u8) -> Result<()> {
        use std::os::windows::{ffi::OsStringExt, io::AsRawHandle};
        let state = agent.lock().map_err(|_| "agent unavailable")?;
        if state.keys.is_none() || !(1..=16).contains(&uses) {
            return Err("locked or invalid use limit");
        }
        // The owner selects the exact PID. SQOS anonymous prevents a pipe server
        // from impersonating the broker even during an unsuccessful attachment.
        let pipe = OpenOptions::new()
            .read(true)
            .write(true)
            .security_qos_flags(0x100000)
            .open(format!(r"\\.\pipe\mrml-git-fixture-{pid}"))
            .map_err(|_| "local client unavailable")?;
        let mut image = vec![0u16; 32768];
        let n = mrml_runtime::approved_git_pipe_image(
            pipe.as_raw_handle() as usize,
            pid,
            &mut image,
            state.image_pinned_at,
        )
        .ok_or("client logon identity mismatch")?;
        let image = PathBuf::from(std::ffi::OsString::from_wide(&image[..n]));
        if image
            .canonicalize()
            .map_err(|_| "client image unavailable")?
            != state.client
        {
            return Err("client image mismatch");
        }
        if Arc::strong_count(&state.readers) >= 9 {
            return Err("client limit reached");
        }
        let permit = Arc::clone(&state.readers);
        let deadline = Instant::now() + Duration::from_secs(60);
        let generation = state.generation;
        drop(state);
        let read = pipe.try_clone().map_err(|_| "missing client pipe")?;
        let agent = Arc::clone(agent);
        std::thread::Builder::new()
            .spawn(move || Self::serve(agent, generation, uses, read, pipe, permit, deadline))
            .map_err(|_| "cannot start grant")?;
        Ok(())
    }

    fn serve(
        agent: Arc<Mutex<Self>>,
        generation: u64,
        uses: u8,
        read: impl Read + Send + 'static,
        mut response: impl Write,
        permit: Arc<()>,
        deadline: Instant,
    ) -> Result<()> {
        let mut requests = BufReader::new(read);
        let (send, receive) = std::sync::mpsc::sync_channel(1);
        let (answered, next_request) = std::sync::mpsc::sync_channel(0);
        let reader_permit = Arc::clone(&permit);
        std::thread::spawn(move || {
            let _reader_permit = reader_permit;
            loop {
                let mut line = String::new();
                let result = requests.by_ref().take(1100).read_line(&mut line);
                match result {
                    Ok(0) => break,
                    Ok(n) if n < 1100 && line.ends_with('\n') => {
                        if send.send(Ok(line)).is_err() || next_request.recv().is_err() {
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
            let line =
                match receive.recv_timeout(deadline.saturating_duration_since(Instant::now())) {
                    Ok(line) => line?,
                    Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => break,
                    Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {
                        return Err("grant expired");
                    }
                };
            let reply = match line.trim_end_matches(['\r', '\n']).strip_prefix("commit ") {
                Some(message) if left > 0 && Instant::now() < deadline => {
                    left -= 1;
                    let mut state = agent.lock().map_err(|_| "agent unavailable")?;
                    if Instant::now() >= deadline {
                        return Err("grant expired");
                    }
                    state
                        .sign_granted(generation, message)
                        .unwrap_or_else(|e| format!("DENIED {e}"))
                }
                _ => "DENIED outside grant".into(),
            };
            writeln!(response, "{reply}")
                .and_then(|_| response.flush())
                .map_err(|_| "client disconnected")?;
            answered.send(()).map_err(|_| "client disconnected")?;
        }
        Ok(())
    }
    fn grant(agent: &Arc<Mutex<Self>>, uses: u8) -> Result<()> {
        let state = agent.lock().map_err(|_| "agent unavailable")?;
        if state.keys.is_none() {
            return Err("locked");
        }
        if !(1..=16).contains(&uses) {
            return Err("invalid use limit");
        }
        if Arc::strong_count(&state.readers) >= 9 {
            return Err("client limit reached");
        }
        let permit = Arc::clone(&state.readers);
        let deadline = Instant::now() + Duration::from_secs(60);
        let generation = state.generation;
        // Only the broker-launched executable receives these fresh pipe ends.
        // No public listener, token on disk, or transferable command-line secret.
        let mut child = Command::new(&state.client)
            .arg("agent-request")
            .current_dir(&state.root)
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
        drop(state);
        let agent = Arc::clone(agent);
        let serve = move || {
            let result = (|| {
                let response = child.stdin.take().ok_or("missing client pipe")?;
                let requests = child.stdout.take().ok_or("missing client pipe")?;
                Self::serve(
                    agent, generation, uses, requests, response, permit, deadline,
                )
            })();
            let _ = child.kill();
            let _ = child.wait();
            result
        };
        std::thread::Builder::new()
            .spawn(serve)
            .map_err(|_| "cannot start grant")?;
        Ok(())
    }
}

fn run() -> Result<()> {
    let args: Vec<_> = std::env::args_os().skip(1).collect();
    if !(4..=5).contains(&args.len())
        || !(args[0] == "fixture-session" || args[0] == "fixture-linked-session")
        || !(args[3] == "--notify" || args[3] == "--headless-fixture")
    {
        return Err(
            "usage: mrml-git-session-agent fixture-session NEW-DIRECTORY APPROVED-CLIENT --notify|--headless-fixture",
        );
    }
    let format = match args.get(4).and_then(|arg| arg.to_str()) {
        None if args.len() == 4 => ObjectFormat::Sha1,
        Some("--object-format=sha1") => ObjectFormat::Sha1,
        Some("--object-format=sha256") => ObjectFormat::Sha256,
        _ => return Err("invalid fixture object format"),
    };
    let agent = Arc::new(Mutex::new(Agent::create(
        Path::new(&args[1]),
        Path::new(&args[2]),
        args[3] == "--notify",
        format,
    )?));
    agent
        .lock()
        .map_err(|_| "agent unavailable")?
        .linked_fixture = args[0] == "fixture-linked-session";
    let authority = agent
        .lock()
        .map_err(|_| "agent unavailable")?
        .authority
        .clone();
    println!("READY locked");
    let stdin = io::stdin();
    use std::os::windows::io::AsRawHandle;
    let owner_pipe = mrml_runtime::is_git_owner_pipe(stdin.as_raw_handle() as usize);
    use std::os::windows::io::AsHandle;
    // Reading one command byte at a time avoids buffering the following binary
    // unlock factor in an ordinary stdin buffer. Only locked pages receive it.
    let mut owner = File::from(
        stdin
            .as_handle()
            .try_clone_to_owned()
            .map_err(|_| "owner channel unavailable")?,
    );
    loop {
        let mut command = Vec::with_capacity(96);
        loop {
            let mut byte = [0u8];
            if owner.read(&mut byte).map_err(|_| "owner channel closed")? == 0 {
                authority.close();
                agent.lock().map_err(|_| "agent unavailable")?.retire()?;
                return if command.is_empty() {
                    Ok(())
                } else {
                    Err("incomplete owner command")
                };
            }
            if byte[0] == b'\n' {
                break;
            }
            if command.len() == 192 || !byte[0].is_ascii() {
                return Err("invalid owner command");
            }
            command.push(byte[0]);
        }
        let line = std::str::from_utf8(&command)
            .map_err(|_| "invalid owner command")?
            .trim_end_matches('\r');
        let result = match line {
            cmd if owner_pipe && cmd.starts_with("attest-mailbox ") => agent
                .lock()
                .map_err(|_| "agent unavailable")?
                .attest_mailbox(&cmd[15..]),
            cmd if cmd == "enroll-fixture" || cmd.starts_with("unlock-fixture ") => {
                if !owner_pipe {
                    return Err("protected owner pipe required");
                }
                let mut factor =
                    mrml_runtime::LockedPages::<32>::new().ok_or("cannot lock owner factor")?;
                owner
                    .read_exact(factor.bytes_mut())
                    .map_err(|_| "incomplete owner factor")?;
                let id = cmd.strip_prefix("unlock-fixture ");
                agent
                    .lock()
                    .map_err(|_| "agent unavailable")?
                    .protected(id, &factor)
                    .map(|id| println!("IDENTITY {id}"))
            }
            cmd if cmd.starts_with("forget-fixture ") => {
                let mut state = agent.lock().map_err(|_| "agent unavailable")?;
                state.revoke(true)?;
                mrml_runtime::forget_git_fixture(&cmd[15..]).ok_or("identity unavailable")
            }
            "add" => agent.lock().map_err(|_| "agent unavailable")?.add(),
            "list" => {
                println!(
                    "{}",
                    if agent
                        .lock()
                        .map_err(|_| "agent unavailable")?
                        .keys
                        .is_some()
                    {
                        "loaded"
                    } else {
                        "empty"
                    }
                );
                Ok(())
            }
            "lock" | "remove" => agent.lock().map_err(|_| "agent unavailable")?.revoke(true),
            "revoke" => agent.lock().map_err(|_| "agent unavailable")?.revoke(false),
            cmd if cmd.starts_with("attach ") => {
                let mut fields = cmd[7..].split_ascii_whitespace();
                match (
                    fields.next().and_then(|v| v.parse().ok()),
                    fields.next().and_then(|v| v.parse().ok()),
                    fields.next(),
                ) {
                    (Some(pid), Some(uses), None) => Agent::attach(&agent, pid, uses),
                    _ => Err("invalid attachment"),
                }
            }
            "quit" => {
                authority.close();
                agent.lock().map_err(|_| "agent unavailable")?.retire()?;
                break;
            }
            cmd if cmd.starts_with("grant-active ") => cmd[13..]
                .parse::<u8>()
                .map_err(|_| "invalid use limit")
                .and_then(|n| Agent::grant(&agent, n)),
            cmd if cmd.starts_with("grant ") => cmd[6..]
                .parse::<u8>()
                .map_err(|_| "invalid use limit")
                .and_then(|n| Agent::grant(&agent, n)),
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
    fn established_fixture_requires_owner_factor_after_restart() {
        struct Enrollment(String);
        impl Drop for Enrollment {
            fn drop(&mut self) {
                let _ = mrml_runtime::forget_git_fixture(&self.0);
            }
        }
        let root = std::env::temp_dir().join(format!(
            "mrml-established-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir(&root).unwrap();
        let client = std::env::current_exe().unwrap();
        let mut factor = mrml_runtime::LockedPages::new().unwrap();
        mrml_runtime::fill_random(factor.bytes_mut()).unwrap();
        let mut first =
            Agent::create(&root.join("first"), &client, false, ObjectFormat::Sha1).unwrap();
        let id = Enrollment(first.protected(None, &factor).unwrap());
        let pubkey = ed25519_public(first.keys.as_ref().unwrap().seed.bytes());
        first.revoke(true).unwrap();
        drop(first);
        let mut second =
            Agent::create(&root.join("second"), &client, false, ObjectFormat::Sha1).unwrap();
        let wrong = mrml_runtime::LockedPages::new().unwrap();
        assert!(second.protected(Some(&id.0), &wrong).is_err());
        assert!(second.keys.is_none());
        assert_eq!(second.protected(Some(&id.0), &factor).unwrap(), id.0);
        assert_eq!(
            ed25519_public(second.keys.as_ref().unwrap().seed.bytes()),
            pubkey
        );
        assert!(
            second
                .sign("established identity")
                .unwrap()
                .starts_with("SIGNED ")
        );
        drop(second);
        fs::remove_dir_all(root).unwrap();
    }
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
        let mut agent = Agent::create(&root, &client, false, ObjectFormat::Sha1).unwrap();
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
        let pq = &agent.keys.as_ref().unwrap().public;
        agent.repo.verify_dual_commit(id, &pubkey, pq).unwrap();
        let notes = root.join(".git/refs/notes/mrml-ml-dsa-65-v1");
        let first_tip = fs::read(&notes).unwrap();
        let audit = root.join(".git/agent-audit");
        let successful = fs::read_to_string(&audit).unwrap();
        assert_eq!(successful.matches("use-start").count(), 2);
        assert_eq!(
            successful
                .matches("notice-disabled-for-headless-fixture")
                .count(),
            2
        );
        let lock = notes.with_extension("lock");
        fs::write(&lock, b"another writer").unwrap();
        assert_eq!(agent.sign("contended"), Err("proof ref locked"));
        assert_eq!(fs::read(&notes).unwrap(), first_tip);
        assert_eq!(fs::read(&lock).unwrap(), b"another writer");
        fs::remove_file(&lock).unwrap();
        let foreign = format!("{id}\n");
        fs::write(&notes, &foreign).unwrap();
        assert_eq!(agent.sign("stale history"), Err("stale proof ref"));
        assert_eq!(fs::read(&notes).unwrap(), foreign.as_bytes());
        assert!(!lock.exists());
        assert_eq!(fs::read_to_string(&audit).unwrap(), successful);
        fs::write(&notes, &first_tip).unwrap();
        // A read-sharing observer allows history validation but blocks replacement.
        let observer = OpenOptions::new()
            .read(true)
            .share_mode(1)
            .open(&notes)
            .unwrap();
        assert_eq!(
            agent.sign("publication blocked"),
            Err("notes ref activation failed")
        );
        assert_eq!(fs::read(&notes).unwrap(), first_tip);
        assert!(!lock.exists());
        let failed = fs::read_to_string(&audit).unwrap();
        let tail = failed.strip_prefix(&successful).unwrap();
        assert_eq!(tail.matches("use-start").count(), 2);
        assert_eq!(
            tail.matches("notice-disabled-for-headless-fixture").count(),
            2
        );
        assert!(!tail.contains("dual completed"));
        assert!(tail.ends_with("failed after key access\n"));
        drop(observer);
        assert!(agent.repo.head().unwrap().is_none());
        std::fs::write(root.join(".git/HEAD"), "ref: refs/heads/other\n").unwrap();
        assert!(agent.sign("wrong branch").is_err());
        let generation = agent.generation;
        agent.revoke(false).unwrap();
        assert_eq!(
            agent.sign_granted(generation, "revoked"),
            Err("grant revoked")
        );
        let generation = agent.generation;
        agent.revoke(true).unwrap();
        let retired = fs::read_to_string(&audit).unwrap();
        assert_eq!(
            agent.sign_granted(generation, "retired"),
            Err("grant revoked")
        );
        assert_eq!(agent.sign("locked"), Err("locked"));
        assert_eq!(fs::read_to_string(&audit).unwrap(), retired);
        agent.add().unwrap();
        assert_eq!(
            agent.sign_granted(generation, "reloaded"),
            Err("grant revoked")
        );
        drop(agent);
        std::fs::remove_dir_all(root).unwrap();
    }
    // Pause an admitted request before a specific irreversible step. A separate
    // observer closes its authority while the signing thread still owns Agent.
    fn retire_in_flight(step: &'static str, format: ObjectFormat) {
        use std::sync::{Arc, Mutex, mpsc};
        let root = std::env::temp_dir().join(format!(
            "mrml-retirement-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let mut agent =
            Agent::create(&root, &std::env::current_exe().unwrap(), false, format).unwrap();
        agent.add().unwrap();
        let generation = agent.generation;
        agent
            .sign_granted(generation, "establish proof history")
            .unwrap();
        let proof = root.join(".git/refs/notes/mrml-ml-dsa-65-v1");
        let audit = root.join(".git/agent-audit");
        let tip = fs::read(&proof).unwrap();
        let prior = fs::read(&audit).unwrap();
        let authority = agent.authority.clone();
        let (paused, reached) = mpsc::channel();
        let (resume, proceed) = mpsc::channel();
        agent.before_step = Some(Box::new(move |current| {
            if current == step {
                paused.send(()).unwrap();
                proceed.recv_timeout(Duration::from_secs(10)).unwrap();
            }
        }));
        let agent = Arc::new(Mutex::new(agent));
        let worker = agent.clone();
        let request = std::thread::spawn(move || {
            worker.lock().unwrap().sign_granted(generation, "in flight")
        });
        reached.recv_timeout(Duration::from_secs(10)).unwrap();
        authority.close();
        resume.send(()).unwrap();
        {
            let mut state = agent.lock().unwrap();
            state.retire().unwrap();
            assert!(state.keys.is_none());
            assert_eq!(
                state.sign_granted(generation, "later"),
                Err("grant revoked")
            );
        }
        assert_eq!(request.join().unwrap(), Err("grant retired"));
        assert_eq!(fs::read(&proof).unwrap(), tip);
        assert!(!proof.with_extension("lock").exists());
        let log = fs::read(audit).unwrap();
        let tail = std::str::from_utf8(log.strip_prefix(prior.as_slice()).unwrap()).unwrap();
        let mut expected = String::new();
        for algorithm in ["Ed25519", "ML-DSA-65"] {
            if step == algorithm {
                break;
            }
            expected.push_str(&format!("git-commit {algorithm} use-start\ngit-commit {algorithm} notice-disabled-for-headless-fixture\n"));
        }
        if step != "Ed25519" {
            expected.push_str("git-commit failed after key access\n");
        }
        expected.push_str("git-commit grants locked\n");
        assert_eq!(tail, expected);
        drop(agent);
        fs::remove_dir_all(root).unwrap();
        println!("{format:?} retirement before {step}: passed");
    }
    #[test]
    fn in_flight_retirement_fences_each_step() {
        for format in [ObjectFormat::Sha1, ObjectFormat::Sha256] {
            for step in ["Ed25519", "ML-DSA-65", "publish"] {
                retire_in_flight(step, format);
            }
        }
    }
}

#[cfg(all(test, windows))]
#[path = "../tests/windows/inherited_approval.rs"]
mod inherited_approval;
