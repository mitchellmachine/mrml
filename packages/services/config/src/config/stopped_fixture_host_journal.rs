//! On-disk transaction preparation only. The test process owns these paths.
//! Storage authority requires a separately admitted process/handle boundary.
extern crate std;

use self::std::{
    env, format, fs, io,
    io::Write as _,
    path::{Path, PathBuf},
    process::{Command, Stdio},
    string::String,
    thread,
    time::{Duration, Instant},
    time::{SystemTime, UNIX_EPOCH},
};
use super::{RELEASE_SIGNER, StoppedFixtureSetting};
use core::fmt::Write as _;
use mrml_deployment::{DeploymentService, GenerationCandidate};
use mrml_kernel::{CapabilitySpace, ObjectId, Rights};
use mrml_storage::{AUTHORITY_RECOVERY_STATE_BYTES, decode_canonical_authority_recovery_state};

type State = [u8; AUTHORITY_RECOVERY_STATE_BYTES];
const VOLUME: [u8; 16] = [0x51; 16];

fn hex(bytes: &[u8]) -> String {
    let mut encoded = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        write!(encoded, "{byte:02X}").expect("write to string");
    }
    encoded
}

// This value uses the fixture owner's existing activation and boot-profile commitment.
// It is a lookup key, never an approval token.
struct Journal<'a> {
    sqlite: &'a Path,
    path: PathBuf,
    binding: [u8; 40],
}

impl Journal<'_> {
    fn sql(&self, statement: &str) -> io::Result<String> {
        let out = Command::new(self.sqlite)
            .args(["-batch", "-bail", "-noinit", "-nofollow", "-ifexists"])
            .arg(&self.path)
            .arg(format!(
                "PRAGMA trusted_schema=OFF; PRAGMA synchronous=EXTRA;
                 CREATE TEMP TABLE settings(ok INTEGER NOT NULL CHECK(ok=1));
                 INSERT INTO settings SELECT
                     (SELECT journal_mode FROM pragma_journal_mode)='delete' AND
                     (SELECT synchronous FROM pragma_synchronous)=3;
                 {statement}"
            ))
            .output()?;
        if !out.status.success() {
            return Err(io::Error::other(
                "journal operation did not confirm success",
            ));
        }
        String::from_utf8(out.stdout).map_err(|_| io::Error::other("invalid sqlite result"))
    }

    fn initialize(&self, initial: &State) -> io::Result<()> {
        if !is_state(initial, 8, 1) {
            return Err(io::Error::other("invalid initial fixture state"));
        }
        // Initialization is a separate owner operation. Failures leave custody
        // with that owner. Neither reopening nor CAS may initialize a new record.
        // Only the journal owner may enumerate its private directory. Reopening
        // a committed journal does not use this fresh-initialization path.
        let dir = self.path.parent().ok_or(io::ErrorKind::InvalidInput)?;
        if fs::read_dir(dir)?.next().transpose()?.is_some() {
            return Err(io::ErrorKind::DirectoryNotEmpty.into());
        }
        fs::File::create_new(&self.path)?.sync_all()?;
        self.sql(&format!(
            "BEGIN IMMEDIATE;
             CREATE TABLE anchor (
                 id INTEGER PRIMARY KEY CHECK(id=1),
                 binding BLOB NOT NULL CHECK(length(binding)=40),
                 state BLOB NOT NULL CHECK(length(state)=64)
             ) STRICT;
             INSERT INTO anchor VALUES(1,X'{}',X'{}'); COMMIT;",
            hex(&self.binding),
            hex(initial)
        ))?;
        Ok(())
    }

    fn matches(&self, state: &State) -> io::Result<bool> {
        let result = self.sql(&format!(
            "SELECT count(*) FROM anchor WHERE id=1 AND binding=X'{}' AND state=X'{}';",
            hex(&self.binding),
            hex(state)
        ))?;
        match result.trim() {
            "0" => Ok(false),
            "1" => Ok(true),
            _ => Err(io::Error::other("invalid record count")),
        }
    }

    fn update(&self, expected: &State, next: &State) -> io::Result<String> {
        if !is_state(expected, 8, 1) || !is_state(next, 9, 2) {
            return Err(io::Error::other("invalid fixture transition"));
        }
        Ok(format!(
            "BEGIN IMMEDIATE;
             UPDATE anchor SET state=X'{}' WHERE id=1 AND binding=X'{}' AND state=X'{}';",
            hex(next),
            hex(&self.binding),
            hex(expected)
        ))
    }

    // Synchronize the test driver with SQLite after it performed the update
    // and before COMMIT. The subprocess is blocked waiting for further input.
    fn interrupt_writer(&self, expected: &State, next: &State) -> io::Result<()> {
        let parent = self
            .path
            .parent()
            .ok_or_else(|| io::Error::other("no journal directory"))?;
        let marker = parent.join("write-observed");
        let mut child = Command::new(self.sqlite)
            .args(["-batch", "-bail", "-noinit", "-nofollow", "-ifexists"])
            .arg(&self.path)
            .current_dir(parent)
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .spawn()?;
        let operation = (|| -> io::Result<()> {
            let input = child
                .stdin
                .as_mut()
                .ok_or_else(|| io::Error::other("missing input pipe"))?;
            writeln!(
                input,
                "PRAGMA synchronous=EXTRA; {}",
                self.update(expected, next)?
            )?;
            writeln!(input, ".once write-observed\nSELECT changes();")?;
            input.flush()?;
            let deadline = Instant::now() + Duration::from_secs(5);
            loop {
                if fs::read_to_string(&marker).is_ok_and(|s| s.trim() == "1") {
                    return Ok(());
                }
                if child.try_wait()?.is_some() || Instant::now() >= deadline {
                    return Err(io::Error::other(
                        "writer did not reach the uncommitted update",
                    ));
                }
                thread::sleep(Duration::from_millis(10));
            }
        })();
        let kill = child.kill();
        drop(child.stdin.take());
        child.wait()?;
        if marker.exists() {
            fs::remove_file(marker)?;
        }
        operation?;
        kill
    }

    fn compare_and_store(&self, expected: &State, next: &State) -> io::Result<bool> {
        let update = self.update(expected, next)?;
        let result = self.sql(&format!("{update} COMMIT; SELECT changes();"))?;
        match result.trim() {
            "0" => Ok(false),
            "1" => Ok(true),
            _ => Err(io::Error::other("unconfirmed journal update")),
        }
    }
}

#[cfg(all(target_os = "linux", feature = "stopped-replacement-fixture"))]
pub(crate) fn serve_stopped(
    stream: crate::hosted_recovery_probe::broker_fixture::linux::VerifiedStream,
    op: crate::hosted_recovery_probe::broker_fixture::operation::Operation,
    ready: impl FnOnce() -> io::Result<()>,
) -> io::Result<()> {
    use crate::hosted_recovery_probe::broker_fixture::operation::Operation;
    let dir = Path::new("/var/lib/mrml-broker");
    let binding = op.journal_binding();
    let name = if op == Operation::ReadServiceFiles { "file-reads.db" } else { "journal.db" };
    let mut db = Journal { sqlite: Path::new("/usr/bin/sqlite3"), path: dir.join(name), binding };
    let old = state(8, 1);
    let next = state(9, 2);
    match op {
        Operation::Recover | Operation::ReadServiceFiles => {
            db.initialize(&old)?;
            fs::File::open(dir)?.sync_all()?;
            db.interrupt_writer(&old, &next)?;
            if !db.matches(&old)? { return Err(io::Error::other("interrupted transaction did not roll back")); }
            ready()?;
            stream.serve_record(&binding, &mut db, &old, &next)?;
        }
        Operation::CheckRestored => {
            if !db.matches(&next)? { return Err(io::Error::other("committed state absent after restart")); }
            ready()?;
            stream.serve_restored(&binding, &mut db, &next)?;
        }
    }
    if !db.matches(&next)? { return Err(io::Error::other("unconfirmed durable state")); }
    Ok(())
}

fn is_state(bytes: &State, epoch: u64, generation: u32) -> bool {
    decode_canonical_authority_recovery_state(bytes).is_ok_and(|state| {
        state.accepted_volume().map(|v| v.bytes()) == Some(VOLUME)
            && state.accepted_root_generation() == 14
            && state.accepted_epoch() == epoch
            && state.accepted_handle_generation() == generation
    })
}

fn state(epoch: u64, generation: u32) -> State {
    let mut bytes = [0; AUTHORITY_RECOVERY_STATE_BYTES];
    bytes[..16].copy_from_slice(b"MRML-AUTHSTATE1\0");
    bytes[16..24].copy_from_slice(&epoch.to_le_bytes());
    bytes[24..28].copy_from_slice(&generation.to_le_bytes());
    bytes[32..48].copy_from_slice(&VOLUME);
    bytes[48..56].copy_from_slice(&14u64.to_le_bytes());
    bytes
}

fn fixture_binding() -> [u8; 40] {
    let release = fs::read(
        PathBuf::from(env::var_os("MRML_STOPPED_PING_PONG_FIXTURE").unwrap()).join("system.mrs"),
    )
    .unwrap();
    let root = ObjectId(0x4445_504c_4f59);
    let mut caps = CapabilitySpace::<2>::new();
    let write = caps.insert(root, Rights::CONTROL).unwrap();
    let read = caps.insert(root, Rights::READ).unwrap();
    let mut deployment = DeploymentService::<1>::new(root).unwrap();
    let candidate =
        GenerationCandidate::from_system_release(&release, &RELEASE_SIGNER, 12, 2).unwrap();
    let staged = deployment.stage(&caps, write, candidate).unwrap();
    let prepared = deployment
        .prepare_activation(&caps, write, staged, None)
        .unwrap();
    deployment
        .commit_activation(&caps, write, prepared)
        .unwrap();
    let activation = deployment.active_release(&caps, read).unwrap().unwrap();
    StoppedFixtureSetting::value(activation)
        .unwrap()
        .as_bytes()
        .try_into()
        .unwrap()
}


// This loopback case tests the bounded protocol over a real durable store.
// OS enforcement of broker and recovery identity is tested only in Linux.
#[cfg(feature = "stopped-replacement-fixture")]
#[test]
#[ignore = "requires the signed disposable release and a verified host SQLite"]
fn socket_reopen_allows_one_load_and_refuses_advance() {
    use crate::hosted_recovery_probe::broker_fixture::{BrokerJournal, serve, serve_restored_record};
    use mrml_storage::AuthorityRecoveryStateStore;
    use self::std::net::{TcpListener, TcpStream};
    let sqlite = PathBuf::from(env::var_os("MRML_FIXTURE_SQLITE").unwrap());
    let binding = fixture_binding();
    assert_eq!(binding, crate::hosted_recovery_probe::broker_fixture::operation::BINDING);
    let dir = env::temp_dir().join(format!("mrml-reopen-socket-{}", std::process::id()));
    fs::create_dir(&dir).unwrap();
    let path = dir.join("journal.db");
    let old = state(8, 1);
    let next = state(9, 2);
    let open = || Journal { sqlite: &sqlite, path: path.clone(), binding };
    open().initialize(&old).unwrap();
    for round in 0..3 {
        let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let client = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let (server, peer) = listener.accept().unwrap();
        assert_eq!(peer, client.local_addr().unwrap());
        for stream in [&server, &client] {
            stream.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
            stream.set_write_timeout(Some(Duration::from_secs(10))).unwrap();
        }
        thread::scope(|scope| {
            let worker = scope.spawn(move || {
                let mut journal = open();
                let input = server.try_clone().unwrap();
                if round == 0 {
                    serve(input, server, &binding, &mut journal, &old, &next)
                } else {
                    serve_restored_record(input, server, &binding, &mut journal, &next)
                }
            });
            let mut journal = BrokerJournal::new(binding, client.try_clone().unwrap(), client);
            let mut loaded = [0; AUTHORITY_RECOVERY_STATE_BYTES];
            journal.load_authenticated(&mut loaded).unwrap();
            assert_eq!(loaded, if round == 0 { old } else { next });
            if round == 0 {
                journal.compare_and_store(&old, &next).unwrap();
            } else if round == 2 {
                assert!(journal.compare_and_store(&next, &old).is_err());
            }
            drop(journal);
            assert_eq!(worker.join().unwrap().is_ok(), round != 2);
        });
    }
    assert!(open().matches(&next).unwrap());
    fs::remove_file(path).unwrap();
    fs::remove_dir(dir).unwrap();
}

#[test]
#[ignore = "requires the exact signed release and host-selected SQLite executable"]
fn transaction_survives_fixture_restore_and_abandoned_update() {
    let sqlite = PathBuf::from(env::var_os("MRML_FIXTURE_SQLITE").unwrap());
    assert!(sqlite.is_absolute() && sqlite.is_file());
    let nonce = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let root = env::temp_dir().join(format!("mrml-journal-{}-{nonce}", std::process::id()));
    fs::create_dir(&root).unwrap();
    let outside = root.join("owner");
    let volume = root.join("disposable-volume");
    fs::create_dir(&outside).unwrap();
    fs::create_dir(&volume).unwrap();

    let binding = fixture_binding();
    let journal = Journal {
        sqlite: &sqlite,
        path: outside.join("anchor.db"),
        binding,
    };
    let old = state(8, 1);
    let next = state(9, 2);
    let checkpoint = volume.join("expected-state");
    let saved = root.join("saved-volume-state");
    fs::write(&checkpoint, old).unwrap();
    fs::copy(&checkpoint, &saved).unwrap();
    let check = || -> State { fs::read(&checkpoint).unwrap().try_into().unwrap() };

    let missing = Journal { sqlite: &sqlite, path: root.join("absent/anchor.db"), binding };
    assert_eq!(missing.initialize(&old).unwrap_err().kind(), io::ErrorKind::NotFound);
    let occupied = outside.join("existing");
    fs::write(&occupied, b"keep").unwrap();
    assert_eq!(journal.initialize(&old).unwrap_err().kind(), io::ErrorKind::DirectoryNotEmpty);
    assert_eq!(fs::read(&occupied).unwrap(), b"keep");
    assert!(!journal.path.exists());
    fs::remove_file(occupied).unwrap();
    journal.initialize(&old).unwrap();
    assert_eq!(journal.initialize(&old).unwrap_err().kind(), io::ErrorKind::DirectoryNotEmpty);
    assert!(journal.matches(&old).unwrap());
    journal.interrupt_writer(&old, &next).unwrap();
    assert!(journal.matches(&old).unwrap());
    assert!(!journal.matches(&next).unwrap());
    let mut other = binding;
    other[8] ^= 1;
    let wrong = Journal {
        sqlite: &sqlite,
        path: journal.path.clone(),
        binding: other,
    };
    assert!(!wrong.matches(&old).unwrap());
    assert!(!wrong.compare_and_store(&old, &next).unwrap());
    let mut wrong_root = next;
    wrong_root[48] = 13;
    assert!(journal.compare_and_store(&old, &wrong_root).is_err());
    assert!(journal.compare_and_store(&check(), &next).unwrap());
    fs::write(&checkpoint, next).unwrap();
    assert!(journal.matches(&check()).unwrap());
    fs::copy(&saved, &checkpoint).unwrap();
    assert!(!journal.compare_and_store(&check(), &next).unwrap());
    assert!(journal.matches(&next).unwrap());

    fs::remove_file(checkpoint).unwrap();
    fs::remove_file(saved).unwrap();
    fs::remove_file(journal.path).unwrap();
    fs::remove_dir(volume).unwrap();
    fs::remove_dir(outside).unwrap();
    fs::remove_dir(root).unwrap();
}

impl mrml_storage::AuthorityRecoveryStateStore for Journal<'_> {
    type Error = io::Error;

    fn load_authenticated(&self, output: &mut State) -> io::Result<()> {
        output.fill(0);
        // One SQLite snapshot; reopening cannot initialize a missing row.
        let before = state(8, 1);
        let after = state(9, 2);
        let read = self.sql(&format!(
            "SELECT CASE state WHEN X'{}' THEN 1 WHEN X'{}' THEN 2 ELSE 0 END
             FROM anchor WHERE id=1 AND binding=X'{}';",
            hex(&before),
            hex(&after),
            hex(&self.binding)
        ))?;
        *output = match read.trim() {
            "1" => before,
            "2" => after,
            _ => return Err(io::Error::other("unknown fixture rollback record")),
        };
        Ok(())
    }

    fn compare_and_store(&mut self, expected: &State, next: &State) -> io::Result<()> {
        if Journal::compare_and_store(self, expected, next)? {
            Ok(())
        } else {
            Err(io::Error::other("fixture rollback conflict"))
        }
    }
}

#[test]
#[ignore = "requires the exact public release and host SQLite"]
fn dedicated_pipes_reopen_committed_record_and_refuse_old_checkpoint() {
    use crate::hosted_recovery_probe::broker_fixture::{BrokerJournal, serve};
    use mrml_storage::AuthorityRecoveryStateStore;
    let sqlite = PathBuf::from(env::var_os("MRML_FIXTURE_SQLITE").unwrap());
    let binding = fixture_binding();
    let root = env::temp_dir().join(format!("mrml-config-broker-{}", std::process::id()));
    fs::create_dir(&root).unwrap();
    let path = root.join("journal.db");
    let mut db = Journal {
        sqlite: &sqlite,
        path,
        binding,
    };
    let old = state(8, 1);
    let next = state(9, 2);
    db.initialize(&old).unwrap();
    for (scope, expected, valid) in [(binding, old, true), (binding, next, false)] {
        let (requests, send) = io::pipe().unwrap();
        let (replies, receive) = io::pipe().unwrap();
        thread::scope(|threads| {
            let server = threads.spawn(|| serve(requests, receive, &scope, &mut db, &old, &next));
            let mut client = BrokerJournal::new(scope, replies, send);
            let mut loaded = [0; AUTHORITY_RECOVERY_STATE_BYTES];
            client.load_authenticated(&mut loaded).unwrap();
            assert_eq!(loaded, expected);
            assert_eq!(client.compare_and_store(&old, &next).is_ok(), valid);
            drop(client);
            assert_eq!(server.join().unwrap().is_ok(), valid);
        });
    }
    let (requests, send) = io::pipe().unwrap();
    let (replies, receive) = io::pipe().unwrap();
    thread::scope(|threads| {
        let server = threads.spawn(|| serve(requests, receive, &binding, &mut db, &old, &next));
        let mut wrong = binding;
        wrong[39] ^= 1;
        let client = BrokerJournal::new(wrong, replies, send);
        let mut loaded = [9; AUTHORITY_RECOVERY_STATE_BYTES];
        assert!(client.load_authenticated(&mut loaded).is_err());
        assert_eq!(loaded, [0; AUTHORITY_RECOVERY_STATE_BYTES]);
        assert!(server.join().unwrap().is_err());
    });
    assert!(db.matches(&next).unwrap());
    fs::remove_file(db.path).unwrap();
    fs::remove_dir(root).unwrap();
}
