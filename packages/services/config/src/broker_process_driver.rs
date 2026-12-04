// Linux-only launch driver for the disposable Config test process pair.
// The root fixture owner starts two unprivileged copies of the current test
// binary. Each child inherits one private, one-shot observation channel on
// stdin. The owner keeps the pidfds and alone observes their live targets.
use super::super::std::{
    env, fs, io,
    io::{Read, Write},
    os::{
        fd::{AsFd, OwnedFd},
        linux::{
            net::SocketAddrExt,
            process::{ChildExt, CommandExt as LinuxCommandExt},
        },
        unix::{
            net::{SocketAddr, UnixListener, UnixStream},
            process::CommandExt,
        },
    },
    process::{Child, Command, Stdio},
    thread,
    time::{Duration, Instant},
};
use super::super::{invalid, std};
use super::{Peer, VerifiedStream};

const NAMES: [&str; 2] = [
    "hosted_recovery_probe::broker_fixture::linux::driver::broker_child",
    "hosted_recovery_probe::broker_fixture::linux::driver::recovery_child",
];
const LIMIT: Duration = Duration::from_secs(if cfg!(feature = "stopped-replacement-fixture") { 90 } else { 10 });
const OBSERVE: u8 = 1;
const LISTENING: u8 = 2;

#[cfg(feature = "stopped-replacement-fixture")]
pub(crate) mod stopped { include!("broker_stopped_driver.rs"); }

struct Worker {
    process: Child,
    control: UnixStream,
    uid: u32,
    gid: u32,
}

impl Worker {
    fn spawn(case: &str, uid: u32, gid: u32) -> io::Result<Self> {
        let (owner, worker) = UnixStream::pair()?;
        owner.set_read_timeout(Some(LIMIT))?;
        owner.set_write_timeout(Some(LIMIT))?;
        let process = Command::new(env::current_exe()?)
            .args([
                "--exact",
                case,
                "--include-ignored",
                "-Z",
                "unstable-options",
                "--force-run-in-process",
                "--test-threads=1",
            ])
            .env_clear()
            .env("RUST_MIN_STACK", "16777216")
            .uid(uid)
            .gid(gid)
            .create_pidfd(true)
            .stdin(Stdio::from(OwnedFd::from(worker)))
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()?;
        // After spawn, return the handle without a fallible step. The owner
        // installs it in custody before validating the pidfd.
        Ok(Self {
            process,
            control: owner,
            uid,
            gid,
        })
    }

    fn expect(&mut self, expected: u8) -> io::Result<()> {
        let mut byte = [0];
        self.control.read_exact(&mut byte)?;
        if byte[0] != expected {
            return Err(invalid());
        }
        Ok(())
    }

    fn finish(&mut self, case: &str) -> io::Result<()> {
        let deadline = Instant::now() + LIMIT;
        loop {
            if let Some(status) = self.process.try_wait()? {
                if !status.success() {
                    return Err(invalid());
                }
                break;
            }
            if Instant::now() >= deadline {
                return Err(io::ErrorKind::TimedOut.into());
            }
            thread::sleep(Duration::from_millis(10));
        }
        let mut log = std::string::String::new();
        self.process
            .stdout
            .take()
            .ok_or_else(invalid)?
            .take(4097)
            .read_to_string(&mut log)?;
        let line = std::format!("test {case} ... ok");
        if log.len() > 4096
            || log.lines().filter(|l| *l == line).count() != 1
            || !log
                .lines()
                .any(|l| l.starts_with("test result: ok. 1 passed; 0 failed; 0 ignored;"))
        {
            return Err(invalid());
        }
        Ok(())
    }
}

// Only the capacity owner can provide C. Errors in the fixture operation and
// errors observing child retirement have different release consequences.
pub(crate) type PairRun<C> = Result<(C, io::Result<()>), RetainedWorkers<C>>;

pub(crate) enum RetirementError {
    Stop(io::Error),
    Observe(io::Error),
    Timeout,
}

impl std::fmt::Debug for RetirementError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Stop(error) => f.debug_tuple("Stop").field(error).finish(),
            Self::Observe(error) => f.debug_tuple("Observe").field(error).finish(),
            Self::Timeout => f.write_str("Timeout"),
        }
    }
}

#[must_use = "keep the owner and retry reaping the retained child handles"]
pub(crate) struct RetainedWorkers<C> {
    // Abandoning an uncertain result quarantines the owned guard. Only a
    // successful reap of every spawned child returns it for normal release.
    capacity: core::mem::ManuallyDrop<C>,
    workers: [Option<Worker>; 2],
    pub(crate) operation: io::Result<()>,
    pub(crate) errors: [Option<RetirementError>; 2],
}

impl<C> std::fmt::Debug for RetainedWorkers<C> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RetainedWorkers")
            .field("operation", &self.operation)
            .field("retirement", &self.errors)
            .finish_non_exhaustive()
    }
}

impl<C> RetainedWorkers<C> {
    fn new(capacity: C) -> Self {
        Self {
            capacity: core::mem::ManuallyDrop::new(capacity),
            workers: [None, None],
            operation: Ok(()),
            errors: [None, None],
        }
    }

    // Retry cleanup only. The operation outcome still belongs to the original
    // phase and cannot attest any subsequent restore or journal check.
    pub(crate) fn retry(self) -> PairRun<C> {
        self.retire_until(Instant::now() + LIMIT, Child::try_wait)
    }

    fn retire_until(
        mut self,
        deadline: Instant,
        mut observe: impl FnMut(&mut Child) -> io::Result<Option<std::process::ExitStatus>>,
    ) -> PairRun<C> {
        self.errors = [None, None];
        let mut stop_sent = [false; 2];
        loop {
            let mut waiting = false;
            for (i, slot) in self.workers.iter_mut().enumerate() {
                let Some(worker) = slot else { continue };
                if self.errors[i].is_some() { continue; }
                match observe(&mut worker.process) {
                    Ok(Some(_)) => { *slot = None; }
                    Err(error) => { self.errors[i] = Some(RetirementError::Observe(error)); }
                    Ok(None) => {
                        if !stop_sent[i] {
                            if let Err(error) = worker.process.kill() {
                                self.errors[i] = Some(RetirementError::Stop(error));
                                continue;
                            }
                            stop_sent[i] = true;
                        }
                        if Instant::now() >= deadline {
                            self.errors[i] = Some(RetirementError::Timeout);
                        } else {
                            waiting = true;
                        }
                    }
                }
            }
            if !waiting { break; }
            thread::sleep(deadline.saturating_duration_since(Instant::now()).min(Duration::from_millis(10)));
        }
        if self.workers.iter().all(Option::is_none) {
            Ok((core::mem::ManuallyDrop::into_inner(self.capacity), self.operation))
        } else {
            Err(self)
        }
    }
}

fn owner_channel() -> io::Result<(UnixStream, SocketAddr)> {
    let control = UnixStream::from(io::stdin().as_fd().try_clone_to_owned()?);
    control.set_read_timeout(Some(LIMIT))?;
    control.set_write_timeout(Some(LIMIT))?;
    let credentials = control.peer_cred()?;
    let status = fs::read_to_string("/proc/self/status")?;
    let parent = status
        .lines()
        .find_map(|line| line.strip_prefix("PPid:"))
        .and_then(|p| p.trim().parse::<i32>().ok())
        .ok_or_else(invalid)?;
    if parent <= 1
        || credentials.pid != Some(parent)
        || credentials.uid != 0
        || credentials.gid != 0
    {
        return Err(invalid());
    }
    let address =
        SocketAddr::from_abstract_name(std::format!("mrml-journal-fixture-{parent}").as_bytes())?;
    Ok((control, address))
}

fn observe(stream: UnixStream, mut control: UnixStream) -> io::Result<VerifiedStream> {
    // Measure this exact connected socket before asking the owner about its
    // held pidfd. No self-reported peer identity is sent to the owner.
    VerifiedStream::with_observation(stream, || {
        control.write_all(&[OBSERVE])?;
        let mut observation = [0; 12];
        control.read_exact(&mut observation)?;
        Ok(observation)
    })
}

pub(crate) fn broker_session() -> io::Result<VerifiedStream> {
    let (mut control, address) = owner_channel()?;
    let listener = UnixListener::bind_addr(&address)?;
    listener.set_nonblocking(true)?;
    control.write_all(&[LISTENING])?;
    let deadline = Instant::now() + LIMIT;
    let stream = loop {
        match listener.accept() {
            Ok((stream, _)) => break stream,
            Err(e) if e.kind() == io::ErrorKind::WouldBlock && Instant::now() < deadline => {
                thread::sleep(Duration::from_millis(10))
            }
            Err(e) => return Err(e),
        }
    };
    observe(stream, control)
}

pub(crate) fn recovery_session() -> io::Result<VerifiedStream> {
    let (control, address) = owner_channel()?;
    observe(UnixStream::connect_addr(&address)?, control)
}

#[test]
#[ignore = "private child entry for the disposable fixture owner"]
fn broker_child() {
    broker_session().unwrap();
}

#[test]
#[ignore = "private child entry for the disposable fixture owner"]
fn recovery_child() {
    recovery_session().unwrap();
}

// This case exercises process identity and cleanup only. It deliberately
// issues no approval, opens no database and returns no recovery evidence.
#[test]
#[ignore = "requires the isolated fixture owner and its two dedicated Linux identities"]
fn owner_binds_both_processes() {
    use std::os::unix::fs::MetadataExt;
    let [broker, recovery] =
        super::super::fixture_accounts(&fs::read_to_string("/etc/passwd").unwrap()).unwrap();
    // Require pre-provisioned Linux-owned directories. This driver does not
    // create principals, grant directory access or initialize the journal.
    let journal = fs::symlink_metadata("/var/lib/mrml-broker").unwrap();
    let volume = fs::symlink_metadata("/var/lib/mrml-volume").unwrap();
    assert!(
        journal.is_dir()
            && (journal.uid(), journal.gid()) == broker
            && journal.mode() & 0o7777 == 0o700
    );
    assert!(
        volume.is_dir()
            && volume.uid() == 0
            && volume.gid() == recovery.1
            && volume.mode() & 0o7777 == 0o750
    );
    check_cases(&NAMES);
    exercise_pair((), broker, recovery, &NAMES, |_, _, _| Ok(())).unwrap().1.unwrap();
}

fn check_cases(names: &[&str; 2]) {
    for &case in names {
        let out = Command::new(env::current_exe().unwrap())
            .args(["--list", "--exact", case])
            .output()
            .unwrap();
        assert!(out.status.success());
        let names = std::str::from_utf8(&out.stdout)
            .unwrap()
            .lines()
            .filter_map(|line| line.strip_suffix(": test"))
            .collect::<std::vec::Vec<_>>();
        assert_eq!(names, [case]);
    }
}

fn exercise_pair<C>(
    capacity: C, broker: (u32, u32), recovery: (u32, u32), names: &[&str; 2],
    authorize: impl FnOnce(&C, &mut Worker, &mut Worker) -> io::Result<()>,
) -> PairRun<C> {
    let mut retained = RetainedWorkers::new(capacity);
    retained.operation = (|| {
        let [server, client] = &mut retained.workers;
        let server = server.insert(Worker::spawn(names[0], broker.0, broker.1)?);
        server.process.pidfd()?;
        server.expect(LISTENING)?;
        let client = client.insert(Worker::spawn(names[1], recovery.0, recovery.1)?);
        client.process.pidfd()?;

        // Collect both measurements before either worker may exit.
        server.expect(OBSERVE)?;
        client.expect(OBSERVE)?;
        let broker_observation = Peer {
            process: server.process.pidfd()?,
            uid: server.uid,
            gid: server.gid,
        }
        .observation()?;
        let recovery_observation = Peer {
            process: client.process.pidfd()?,
            uid: client.uid,
            gid: client.gid,
        }
        .observation()?;
        server.control.write_all(&recovery_observation)?;
        client.control.write_all(&broker_observation)?;
        authorize(&retained.capacity, server, client)?;
        server.finish(names[0])?;
        client.finish(names[1])
    })();
    retained.retry()
}

const RETIREMENT_CHILD: &str =
    "hosted_recovery_probe::broker_fixture::linux::driver::retirement_child";

#[test]
#[ignore = "inert child selected by the retirement tests"]
fn retirement_child() {
    let mut control = UnixStream::from(io::stdin().as_fd().try_clone_to_owned().unwrap());
    control.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
    control.write_all(b"R").unwrap();
    let mut command = [0];
    control.read_exact(&mut command).unwrap();
    assert_eq!(&command, b"E");
}

#[cfg(feature = "stopped-replacement-fixture")]
pub(crate) fn check_owned_retirement<C: crate::stopped_fixture::StoppedCustody>(
    capacity: C, transaction: super::super::placement::Transaction,
) -> crate::hosted_recovery_probe::ApprovedBrokerLoan<C> {
    use std::os::unix::fs::MetadataExt;
    assert_ne!(fs::metadata("/proc/self").unwrap().uid(), 0);
    let ids = capacity.lease().registrations();
    let (capacity, refusal) = stopped::place_owned(capacity, transaction).err().unwrap();
    assert!(matches!(refusal.kind(), io::ErrorKind::NotFound | io::ErrorKind::PermissionDenied));
    assert_eq!(capacity.lease().registrations(), ids);
    let mut held = RetainedWorkers::new(crate::hosted_recovery_probe::ApprovedBrokerLoan::issue(capacity, transaction));
    held.workers = [Some(inert_worker()), Some(inert_worker())];
    stopped::check_worker_connection(held.workers[0].as_ref().unwrap());
    let first = held.workers[0].as_ref().unwrap().process.id();
    let held = held.retire_until(Instant::now() + LIMIT, |child| {
        if child.id() == first {
            Err(io::ErrorKind::Unsupported.into())
        } else {
            child.try_wait()
        }
    }).err().unwrap();
    assert!(matches!(held.errors, [Some(RetirementError::Observe(_)), None]));
    assert!(held.workers[0].is_some() && held.workers[1].is_none());
    assert_eq!(held.capacity.lease().registrations(), ids);
    let (capacity, operation) = held.retry().unwrap();
    operation.unwrap();
    assert_eq!(capacity.lease().registrations(), ids);
    capacity
}

fn inert_worker() -> Worker {
    use std::os::unix::fs::MetadataExt;
    let current = fs::metadata("/proc/self").unwrap();
    assert_ne!(current.uid(), 0);
    let mut worker = Worker::spawn(RETIREMENT_CHILD, current.uid(), current.gid()).unwrap();
    worker.expect(b'R').unwrap();
    worker
}

#[test]
#[ignore = "requires an unprivileged Linux host worker"]
fn retirement_confirms_normal_exits() {
    let mut held = RetainedWorkers::new(());
    for slot in &mut held.workers {
        let worker = slot.insert(inert_worker());
        worker.control.write_all(b"E").unwrap();
        worker.finish(RETIREMENT_CHILD).unwrap();
    }
    held.retry().unwrap().1.unwrap();
}

#[test]
#[ignore = "requires an unprivileged Linux host worker"]
fn retirement_stops_both_on_operation_error() {
    let mut held = RetainedWorkers::new(());
    held.workers = [Some(inert_worker()), Some(inert_worker())];
    held.operation = Err(io::ErrorKind::InvalidData.into());
    assert_eq!(held.retry().unwrap().1.unwrap_err().kind(), io::ErrorKind::InvalidData);
}

#[test]
#[ignore = "requires an unprivileged Linux host worker"]
fn retirement_retains_unobserved_child_and_owner_until_retry() {
    // The file-read owner passes an exclusively locked directory to run_pair.
    // Separate opens give the contender its own file description on Linux.
    let path = env::temp_dir().join(std::format!("mrml-retirement-lock-{}", std::process::id()));
    fs::create_dir(&path).unwrap();
    let lock = fs::File::open(&path).unwrap();
    let contender = fs::File::open(&path).unwrap();
    lock.try_lock().unwrap();
    let assert_exclusive = || {
        let error = io::Error::from(contender.try_lock().unwrap_err());
        assert_eq!(error.kind(), io::ErrorKind::WouldBlock);
    };
    let mut held = RetainedWorkers::new(lock);
    held.operation = Err(io::ErrorKind::InvalidData.into());
    held.workers = [Some(inert_worker()), Some(inert_worker())];
    let unobserved = held.workers[0].as_ref().unwrap().process.id();
    let result = held.retire_until(Instant::now() + LIMIT, |child| {
        if child.id() == unobserved {
            Err(io::ErrorKind::Unsupported.into())
        } else {
            child.try_wait()
        }
    });
    let held = result.err().unwrap();
    assert!(matches!(&held.errors, [Some(RetirementError::Observe(e)), None] if e.kind() == io::ErrorKind::Unsupported));
    assert!(held.workers[0].is_some() && held.workers[1].is_none());
    assert_exclusive();
    let held = held.retire_until(Instant::now(), |_| Ok(None)).err().unwrap();
    assert!(matches!(held.errors[0], Some(RetirementError::Timeout)));
    assert_exclusive();
    let (lock, operation) = held.retry().unwrap();
    assert_eq!(operation.unwrap_err().kind(), io::ErrorKind::InvalidData);
    assert_exclusive();
    drop(lock);
    contender.try_lock().unwrap();
    drop(contender);
    fs::remove_dir(&path).unwrap();
}

#[test]
#[ignore = "requires an unprivileged Linux host worker"]
fn retirement_reaps_first_worker_after_handshake_refusal() {
    use std::string::ToString;
    use std::os::unix::fs::MetadataExt;
    let current = fs::metadata("/proc/self").unwrap();
    let ids = (current.uid(), current.gid());
    assert_ne!(ids.0, 0);
    let ((), operation) = exercise_pair((), ids, ids, &[RETIREMENT_CHILD; 2], |_, _, _| {
        panic!("worker handshake should have refused before dispatch")
    }).unwrap();
    assert_eq!(operation.unwrap_err().to_string(), invalid().to_string());
}
