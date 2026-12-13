use super::*;
use super::super::super::operation::{decode, frame, Operation, Role, SELECTION, VOLUME_HASH};
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::Path;

const CASES: [&str; 2] = [
    "hosted_recovery_probe::broker_fixture::linux::driver::stopped::journal_worker",
    "hosted_recovery_probe::broker_fixture::linux::driver::stopped::config_worker",
];
const PEER_CHECKED: u8 = 3;
const JOURNAL_READY: u8 = 4;
const JOURNAL_OS_ERROR: u8 = 5;
const JOURNAL_OCCUPIED: u8 = 6;

// Constructible only after the owner's role- and PID-bound operation was consumed.
pub(crate) struct RecoveryPermit(());
pub(crate) struct FileReadPermit(RecoveryPermit);

pub(crate) struct RecoveryDispatch {
    stream: VerifiedStream,
    operation: Operation,
    permit: RecoveryPermit,
}

type Journal = super::super::super::BrokerJournal<UnixStream, UnixStream>;

pub(crate) enum SelectedRecovery {
    Recover { journal: Journal, permit: RecoveryPermit },
    CheckRestored { journal: Journal },
    ReadServiceFiles { journal: Journal, permit: FileReadPermit },
}

impl RecoveryDispatch {
    pub(crate) fn consume(self, selection: &RecoverySelection, placement_requested: bool, file_startup_requested: bool) -> io::Result<SelectedRecovery> {
        if !selection.allows(self.operation, placement_requested, file_startup_requested) {
            return Err(invalid());
        }
        let journal = self.stream.journal(self.operation.journal_binding())?;
        Ok(match self.operation {
            Operation::Recover => SelectedRecovery::Recover { journal, permit: self.permit },
            Operation::CheckRestored => SelectedRecovery::CheckRestored { journal },
            Operation::ReadServiceFiles => SelectedRecovery::ReadServiceFiles { journal, permit: FileReadPermit(self.permit) },
        })
    }
}

// Only public selectors travel through preflight. The authenticated stream and
// one-use permit stay together until the caller selects the exact operation.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) struct RecoverySelection {
    operation: Operation,
    activation_binding: [u8; 40],
    root_generation: u64,
    authority_digest: [u8; 32],
    config_digest: [u8; 32],
}

impl RecoverySelection {
    fn pinned(operation: Operation) -> Self {
        use super::super::super::operation::{AUTHORITY, BINDING, CONFIG};
        Self {
            operation,
            activation_binding: BINDING,
            root_generation: crate::hosted_recovery_probe::ROOT_GENERATION,
            authority_digest: if operation == Operation::ReadServiceFiles {
                super::super::super::operation::FILE_AUTHORITY
            } else { AUTHORITY },
            config_digest: CONFIG,
        }
    }

    pub(crate) fn matches(&self, operation: Operation) -> bool {
        *self == Self::pinned(operation)
    }

    // Refuse an incompatible callback before opening the journal, including
    // when the peer and checkpoint selection are otherwise correct.
    fn allows(&self, operation: Operation, placement_requested: bool, file_startup_requested: bool) -> bool {
        self.matches(operation)
            && (!placement_requested || operation == Operation::Recover)
            && (!file_startup_requested || operation == Operation::ReadServiceFiles)
    }

    // No I/O or callback into the journal. On a local mismatch, the owner
    // continues to hold the same state. A match moves it out exactly once.
    fn take_matching<T>(
        &self,
        pending: &mut Option<T>,
        operation_of: impl FnOnce(&T) -> Operation,
    ) -> Option<T> {
        pending.take_if(|state| self.matches(operation_of(state)))
    }
}

#[test]
fn local_selector_refusal_preserves_only_the_pending_operation() {
    // Operation data alone exercises selection and ownership. It grants no dispatch.
    let mut pending = Some(Operation::Recover);
    let selected = RecoverySelection::pinned(Operation::Recover);
    let mut wrong = selected;
    wrong.operation = Operation::CheckRestored;
    assert!(wrong.take_matching(&mut pending, |op| *op).is_none());
    wrong = selected;
    wrong.activation_binding[8] ^= 1;
    assert!(wrong.take_matching(&mut pending, |op| *op).is_none());
    wrong = selected;
    wrong.root_generation += 1;
    assert!(wrong.take_matching(&mut pending, |op| *op).is_none());
    wrong = selected;
    wrong.authority_digest[0] ^= 1;
    assert!(wrong.take_matching(&mut pending, |op| *op).is_none());
    wrong = selected;
    wrong.config_digest[0] ^= 1;
    assert!(wrong.take_matching(&mut pending, |op| *op).is_none());
    assert_eq!(selected.take_matching(&mut pending, |op| *op), Some(Operation::Recover));
    assert!(selected.take_matching(&mut pending, |op| *op).is_none());
}

#[test]
fn file_startup_requests_and_placement_callbacks_require_distinct_operations() {
    for op in [Operation::ReadServiceFiles, Operation::CheckRestored, Operation::Recover] {
        let selected = RecoverySelection::pinned(op);
        assert!(selected.allows(op, false, false));
        assert_eq!(selected.allows(op, true, false), op == Operation::Recover);
        assert_eq!(selected.allows(op, false, true), op == Operation::ReadServiceFiles);
        assert!(!selected.allows(op, true, true));
        let mut stale = selected;
        stale.root_generation += 1;
        assert!(!stale.allows(op, false, false));
        assert!(!stale.allows(op, true, false));
        assert!(!stale.allows(op, false, true));
    }
    assert!(!RecoverySelection::pinned(Operation::ReadServiceFiles).allows(Operation::Recover, true, false));
}

fn grant(role: Role) -> io::Result<(Operation, UnixStream)> {
    let (mut owner, _) = owner_channel()?;
    let status = fs::read_to_string("/proc/self/status")?;
    let accounts = super::super::super::fixture_accounts(&fs::read_to_string("/etc/passwd")?)?;
    let (uid, gid) = accounts[role as usize - 1];
    for (label, expected) in [("Uid:", uid), ("Gid:", gid)] {
        let values = status.lines().find_map(|l| l.strip_prefix(label)).ok_or_else(invalid)?;
        let ids: std::vec::Vec<_> = values.split_whitespace().collect();
        if ids.len() != 4 || ids.iter().any(|id| id.parse::<u32>().ok() != Some(expected)) {
            return Err(invalid());
        }
    }
    let groups = status.lines().find_map(|l| l.strip_prefix("Groups:")).ok_or_else(invalid)?;
    if groups.split_whitespace().any(|id| id.parse::<u32>().ok() != Some(gid)) {
        return Err(invalid());
    }
    if !status.lines().any(|l| l.strip_prefix("CapEff:").is_some_and(|s| s.trim() == "0000000000000000")) {
        return Err(invalid());
    }
    owner.write_all(&[PEER_CHECKED])?;
    let mut record = [0; 46];
    owner.read_exact(&mut record)?;
    let op = decode(&record, role, std::process::id())?;
    Ok((op, owner))
}

#[test]
#[ignore = "private journal worker launched by the stopped fixture owner"]
fn journal_worker() { fixture_journal_worker(); }

pub fn fixture_journal_worker() {
    let stream = broker_session().unwrap();
    let (op, mut owner) = grant(Role::Broker).unwrap();
    assert_eq!(
        fs::File::open("/var/lib/mrml-volume/volume.bin").unwrap_err().kind(),
        io::ErrorKind::PermissionDenied,
    );
    let mut ready = false;
    let result = crate::stopped_fixture::host_journal::serve_stopped(stream, op, || {
        owner.write_all(&[JOURNAL_READY])?;
        ready = true;
        Ok(())
    });
    if let Err(error) = &result {
        if !ready {
            // Report only the kind on the controller's existing private channel.
            if let Some(errno) = error.raw_os_error() {
                owner.write_all(&[JOURNAL_OS_ERROR]).unwrap();
                owner.write_all(&errno.to_le_bytes()).unwrap();
            } else if error.kind() == io::ErrorKind::DirectoryNotEmpty {
                owner.write_all(&[JOURNAL_OCCUPIED]).unwrap();
            }
        }
    }
    result.unwrap();
}

#[test]
#[ignore = "private Config worker launched by the stopped fixture owner"]
fn config_worker() { fixture_config_worker(); }

pub fn fixture_config_worker() { recover_worker(false, None); }

#[test]
#[ignore = "private request worker selected only by the stopped pair owner"]
fn placement_request_worker() { fixture_placement_request_worker(); }

pub fn fixture_placement_request_worker() { recover_worker(true, None); }

#[test]
#[ignore = "private file startup request worker selected by the stopped fixture owner"]
fn file_startup_worker() { recover_worker(false, Some(false)); }

#[test]
#[ignore = "private file startup worker expecting the stopped owner to refuse"]
fn file_startup_refused_worker() { recover_worker(false, Some(true)); }

fn recover_worker(propose: bool, file_startup: Option<bool>) {
    use super::super::super::placement;
    let stream = recovery_session().unwrap();
    let (operation, mut owner) = grant(Role::Recovery).unwrap();
    if propose {
        assert_eq!(operation, Operation::Recover);
    }
    assert_eq!(
        fs::File::open(if operation == Operation::ReadServiceFiles {
            "/var/lib/mrml-broker/file-reads.db"
        } else { "/var/lib/mrml-broker/journal.db" }).unwrap_err().kind(),
        io::ErrorKind::PermissionDenied,
    );
    let mut pending = Some(RecoveryDispatch { stream, operation, permit: RecoveryPermit(()) });
    let selection = RecoverySelection::pinned(operation);
    let mut wrong_root = selection;
    wrong_root.root_generation += 1;
    assert!(wrong_root.take_matching(&mut pending, |dispatch| dispatch.operation).is_none());
    let dispatch = selection.take_matching(&mut pending, |dispatch| dispatch.operation).unwrap();
    if let Some(refuse) = file_startup {
        assert_eq!(operation, Operation::ReadServiceFiles);
        let mut visited = false;
        let mut send_request = |proposal: crate::hosted_recovery_probe::tests::FileStartupRequest<'_>| {
            visited = true;
            let channel = accept_placement_owner(&mut owner)?;
            match placement::exchange_file_startup(channel, proposal) {
                Err(e) if refuse && e.kind() == io::ErrorKind::UnexpectedEof => Ok(()),
                Ok(()) if refuse => Err(invalid()),
                result => result,
            }
        };
        assert!(crate::hosted_recovery_probe::tests::recover_broker_fixture(
            dispatch, &selection, Some(&mut send_request),
            None::<fn(placement::StartupRequest<'_, '_>) -> io::Result<()>>,
        ).unwrap());
        assert!(visited);
        return;
    }
    let recovered = crate::hosted_recovery_probe::tests::recover_broker_fixture(
        dispatch, &selection, None, propose.then_some(|request: placement::StartupRequest<'_, '_>| {
            request.exchange(accept_placement_owner(&mut owner)?)
        }),
    ).unwrap();
    assert!(selection.take_matching(&mut pending, |dispatch| dispatch.operation).is_none());
    assert_eq!(recovered, operation != Operation::CheckRestored);
}

fn protected(path: &Path) -> io::Result<fs::Metadata> {
    if !path.is_absolute() { return Err(invalid()); }
    for ancestor in path.ancestors() {
        let md = fs::symlink_metadata(ancestor)?;
        if md.uid() != 0 || md.mode() & 0o022 != 0 || md.file_type().is_symlink() {
            return Err(invalid());
        }
    }
    fs::symlink_metadata(path)
}

fn run_pair<C>(custody: C, accounts: [(u32,u32); 2], op: Operation) -> PairRun<C> {
    exercise_pair(custody, accounts[0], accounts[1], &CASES, |_, broker, recovery| {
        start_recovery(broker, recovery, op)
    })
}

fn start_recovery(broker: &mut Worker, recovery: &mut Worker, op: Operation) -> io::Result<()> {
    broker.expect(PEER_CHECKED)?;
    recovery.expect(PEER_CHECKED)?;
    broker.control.write_all(&frame(op, Role::Broker, broker.process.id()))?;
    expect_journal_ready(&mut broker.control)?;
    recovery.control.write_all(&frame(op, Role::Recovery, recovery.process.id()))
}

fn expect_journal_ready(mut control: impl Read) -> io::Result<()> {
    let mut tag = [0];
    control.read_exact(&mut tag)?;
    match tag[0] {
        JOURNAL_READY => Ok(()),
        JOURNAL_OCCUPIED => Err(io::ErrorKind::DirectoryNotEmpty.into()),
        JOURNAL_OS_ERROR => {
            let mut bytes = [0; 4];
            control.read_exact(&mut bytes)?;
            let errno = i32::from_le_bytes(bytes);
            if !(1..=4095).contains(&errno) { return Err(invalid()); }
            Err(io::Error::from_raw_os_error(errno))
        }
        _ => Err(invalid()),
    }
}

#[test]
fn journal_readiness_preserves_errors_and_requires_success() {
    assert!(expect_journal_ready(&[JOURNAL_READY][..]).is_ok());
    assert_eq!(expect_journal_ready(&[JOURNAL_OCCUPIED][..]).unwrap_err().kind(), io::ErrorKind::DirectoryNotEmpty);
    let denied = expect_journal_ready(&[JOURNAL_OS_ERROR, 13, 0, 0, 0][..]).unwrap_err();
    assert_eq!(denied.kind(), io::ErrorKind::PermissionDenied);
    assert_eq!(denied.raw_os_error(), Some(13));
    assert!(expect_journal_ready(&[JOURNAL_OS_ERROR, 13][..]).is_err());
    assert!(expect_journal_ready(&[JOURNAL_OS_ERROR, 0, 0, 0, 0][..]).is_err());
    assert!(expect_journal_ready(&[0][..]).is_err());
}

// The inherited control socket was created before spawn. Use it to rendezvous,
// then measure credentials on a connection made after the worker took its role.
fn placement_address(pid: u32) -> io::Result<SocketAddr> {
    SocketAddr::from_abstract_name(std::format!("mrml-stopped-placement-{pid}").as_bytes())
}

fn accept_placement_owner(control: &mut UnixStream) -> io::Result<UnixStream> {
    let expected = control.peer_cred()?;
    if expected.pid.is_none() { return Err(invalid()); }
    let listener = UnixListener::bind_addr(&placement_address(std::process::id())?)?;
    listener.set_nonblocking(true)?;
    control.write_all(&[LISTENING])?;
    let deadline = Instant::now() + LIMIT;
    let stream = loop {
        match listener.accept() {
            Ok((stream, _)) => break stream,
            Err(e) if e.kind() == io::ErrorKind::WouldBlock && Instant::now() < deadline => {
                thread::sleep(Duration::from_millis(10));
            }
            Err(e) => return Err(e),
        }
    };
    check_placement_connection(stream, expected, deadline)
}

fn check_placement_connection(
    stream: UnixStream, expected: std::os::unix::net::UCred, deadline: Instant,
) -> io::Result<UnixStream> {
    let actual = stream.peer_cred()?;
    if expected.pid.is_none() || (actual.pid, actual.uid, actual.gid) != (expected.pid, expected.uid, expected.gid) {
        return Err(invalid());
    }
    // A connection can already be queued when the worker resumes after the
    // rendezvous deadline. A successful accept alone cannot establish freshness.
    let remaining = deadline.saturating_duration_since(Instant::now());
    if remaining.is_zero() { return Err(io::ErrorKind::TimedOut.into()); }
    stream.set_read_timeout(Some(remaining))?;
    stream.set_write_timeout(Some(remaining))?;
    Ok(stream)
}

#[test]
fn placement_rendezvous_checks_expiry_identity_and_disconnected_confirmation() {
    let (local, peer) = UnixStream::pair().unwrap();
    let expected = local.peer_cred().unwrap();
    let expired = check_placement_connection(local.try_clone().unwrap(), expected, Instant::now());
    assert_eq!(expired.unwrap_err().kind(), io::ErrorKind::TimedOut);
    let mut other = expected;
    other.pid = None;
    assert!(check_placement_connection(local.try_clone().unwrap(), other, Instant::now() + LIMIT).is_err());
    other.pid = Some(expected.pid.unwrap().checked_add(1).unwrap());
    assert!(check_placement_connection(local.try_clone().unwrap(), other, Instant::now() + LIMIT).is_err());
    let mut checked = check_placement_connection(local, expected, Instant::now() + LIMIT).unwrap();
    drop(peer);
    let result = super::super::super::placement::confirm(&mut checked, [0; 40]);
    assert_eq!(result.unwrap_err().kind(), io::ErrorKind::UnexpectedEof);
}

fn selected_stream(stream: UnixStream, worker: &Worker) -> io::Result<VerifiedStream> {
    VerifiedStream::check(stream, Peer {
        process: worker.process.pidfd()?, uid: worker.uid, gid: worker.gid,
    })
}

#[test]
#[ignore = "private non-root worker for the host connection check"]
fn placement_socket_child() {
    let mut control = UnixStream::from(io::stdin().as_fd().try_clone_to_owned().unwrap());
    assert_ne!(control.peer_cred().unwrap().uid, 0);
    control.set_write_timeout(Some(LIMIT)).unwrap();
    let mut peer = accept_placement_owner(&mut control).unwrap();
    let mut done = [0];
    peer.read_exact(&mut done).unwrap();
    assert_eq!(done, [b'E']);
}

pub(super) fn check_worker_connection(other: &Worker) {
    const CASE: &str = "hosted_recovery_probe::broker_fixture::linux::driver::stopped::placement_socket_child";
    let mut held = RetainedWorkers::new(());
    held.operation = (|| {
        let worker = held.workers[0].insert(Worker::spawn(CASE, other.uid, other.gid)?);
        worker.expect(LISTENING)?;
        let stream = UnixStream::connect_addr(&placement_address(worker.process.id())?)?;
        // Same UID and GID, independently held pidfd for a different child.
        if selected_stream(stream.try_clone()?, other).is_ok() { return Err(invalid()); }
        let mut selected = selected_stream(stream, worker)?;
        selected.0.write_all(b"E")?;
        worker.finish(CASE)
    })();
    held.retry().unwrap().1.unwrap();
}

// Entry for a capacity owner that already holds the exact lease. The ordinary
// journal runner has no such owner and continues to use run_pair.
fn check_placement_request<C: crate::stopped_fixture::StoppedCustody>(
    custody: (crate::hosted_recovery_probe::ApprovedBrokerLoan<C>, fs::File),
    accounts: [(u32, u32); 2],
) -> PairRun<(crate::hosted_recovery_probe::ApprovedBrokerLoan<C>, fs::File)> {
    use super::super::super::placement::PendingRequest;
    let cases = [CASES[0], "hosted_recovery_probe::broker_fixture::linux::driver::stopped::placement_request_worker"];
    check_cases(&cases);
    exercise_pair(custody, accounts[0], accounts[1], &cases, |custody, broker, recovery| {
        start_recovery(broker, recovery, Operation::Recover)?;
        recovery.expect(LISTENING)?;
        let socket = UnixStream::connect_addr(&placement_address(recovery.process.id())?)?;
        let mut selected = selected_stream(socket, recovery)?;
        let mut pending = custody.0.take_request();
        let receipt = PendingRequest::exchange(&mut pending, &mut selected.0)?;
        selected.0.write_all(&receipt)?;
        selected.0.shutdown(std::net::Shutdown::Write)
    })
}

// Explicitly authorize one exchange for the designated file worker. The
// original guard and the owner lock remain with RetainedWorkers through reap.
pub(crate) fn exercise_file_startup<C: crate::stopped_fixture::StoppedCustody>(
    guard: C, refuse: bool,
) -> PairRun<(crate::hosted_recovery_probe::ApprovedBrokerLoan<C>, fs::File)> {
    use super::super::super::placement::PendingRequest;
    let op = Operation::ReadServiceFiles;
    let worker = if refuse {
        "hosted_recovery_probe::broker_fixture::linux::driver::stopped::file_startup_refused_worker"
    } else {
        "hosted_recovery_probe::broker_fixture::linux::driver::stopped::file_startup_worker"
    };
    let cases = [CASES[0], worker];
    check_cases(&cases);
    let lock = fixture_lock().unwrap();
    let accounts = checked_fixture_accounts_for(op);
    let lease = guard.lease();
    guard.check_predevice(lease.activation(), lease.registrations(), lease.charges()).unwrap();
    let loan = crate::hosted_recovery_probe::ApprovedBrokerLoan::issue(
        guard, FixturePlacementOwner::transaction().unwrap(),
    );
    exercise_pair((loan, lock), accounts[0], accounts[1], &cases, |custody, broker, recovery| {
        start_recovery(broker, recovery, op)?;
        recovery.expect(LISTENING)?;
        let socket = UnixStream::connect_addr(&placement_address(recovery.process.id())?)?;
        let mut selected = selected_stream(socket, recovery)?;
        let mut pending = custody.0.take_request();
        if refuse { return selected.0.shutdown(std::net::Shutdown::Write); }
        let receipt = PendingRequest::exchange_for_checkpoint(&mut pending, &mut selected.0, op.selection())?;
        selected.0.write_all(&receipt)?;
        selected.0.shutdown(std::net::Shutdown::Write)
    })
}

fn restore_volume() -> io::Result<()> {
    let src = Path::new("/var/lib/mrml-owner/restore-volume.bin");
    let md = protected(src)?;
    let len = crate::hosted_recovery_probe::HOSTED_RECOVERY_BLOCK_COUNT * crate::hosted_recovery_probe::BLOCK_BYTES as u64;
    if !md.is_file() || md.len() != len { return Err(invalid()); }
    let bytes = fs::read(src)?;
    let mut hash = mrml_crypto::Sha3_256::new();
    hash.update(&bytes);
    if hash.finalize() != VOLUME_HASH { return Err(invalid()); }
    let dir = Path::new("/var/lib/mrml-volume");
    let tmp = dir.join("volume.restore");
    let mut file = fs::File::create_new(&tmp)?;
    file.write_all(&bytes)?;
    file.set_permissions(fs::Permissions::from_mode(0o444))?;
    file.sync_all()?;
    fs::rename(tmp, dir.join("volume.bin"))?;
    fs::File::open(dir)?.sync_all()
}

#[test]
#[ignore = "requires the isolated, provisioned Linux stopped fixture"]
fn recover_restart_and_reject_restored_volume() {
    exercise_recovery_fixture((), fixture_lock().unwrap(), |custody, accounts|
        run_pair(custody, accounts, Operation::Recover))
        .unwrap().1.unwrap();
}

#[test]
#[ignore = "requires the dedicated file-read owner selection, volume and two isolated workers"]
fn recover_and_borrow_approved_service_files() {
    let lock = fixture_lock().unwrap();
    let operation = Operation::ReadServiceFiles;
    run_pair(lock, checked_fixture_accounts_for(operation), operation).unwrap().1.unwrap();
}

// The lock is acquired before spawning either worker. A refused owner can
// recover its reservation immediately. Once a worker exists, only a confirmed
// reap can release the reservation and the same exclusive fixture lock.
fn fixture_lock() -> io::Result<fs::File> {
    let own = Path::new("/var/lib/mrml-owner");
    let metadata = protected(own)?;
    if !metadata.is_dir() || metadata.mode() & 0o7777 != 0o700 {
        return Err(invalid());
    }
    let file = fs::File::open(own)?;
    file.try_lock().map_err(io::Error::from)?;
    Ok(file)
}

#[derive(Debug)]
pub(crate) enum StartupError {
    Owner(io::Error),
    Reservation(crate::ServiceGuestPairError),
}

// This entry belongs to the process that owns both the recovered startup and
// the independent ledgers. Acquire its exclusive fixture lock before charging.
pub(crate) fn place_from_startup<'a, 'p: 'a, 'e: 'a,
    const P: usize, const O: usize, const M: usize, const C: usize,
    const B: usize, const V: usize, const CPU: usize,
    const EP: usize, const EO: usize, const EM: usize, const EC: usize>(
    startup: &'a mut crate::hosted_recovery_probe::StoppedStartup<'_, 2, 6>,
    selected: mrml_package_format::ActivatedSystemRelease,
    supervisor: &'a crate::stopped_fixture::StoppedFixtureSupervisor<'a>,
    workload: &'a mut crate::ServicePairCapacity<'p, P, O, M, C, B, V, CPU>,
    entries: &'a mut crate::ServicePairPool<'e, EP, EO, EM, EC>,
    roles: [(crate::TotalServicePreparationBinding, &'a str); 2],
    staging: &'a mut [u8], transaction: super::super::super::placement::Transaction,
) -> Result<PairRun<(crate::hosted_recovery_probe::ApprovedBrokerLoan<impl crate::stopped_fixture::StoppedCustody + 'a>, fs::File)>, StartupError> {
    let lock = fixture_lock().map_err(StartupError::Owner)?;
    let reservation = startup.reserve_for_broker(selected, supervisor, workload, entries, roles, staging)
        .map_err(StartupError::Reservation)?;
    let loan = crate::hosted_recovery_probe::ApprovedBrokerLoan::issue(reservation, transaction);
    Ok(exercise_recovery_fixture(loan, lock, check_placement_request))
}

// Only this process opens the owner directory and selects the fixed signed
// inputs. Its accounting reservation remains local through both worker pairs.
pub(crate) struct FixturePlacementOwner(fs::File);

impl FixturePlacementOwner {
    pub(crate) fn open() -> io::Result<Self> {
        let lock = fixture_lock()?;
        let policy = Path::new("/var/lib/mrml-owner/owner-selection.txt");
        let md = protected(policy)?;
        if !md.is_file() || md.len() >= 2048
            || mrml_crypto::Sha256::digest(&fs::read(policy)?) != SELECTION {
            return Err(invalid());
        }
        let volume = Path::new("/var/lib/mrml-volume");
        for (file, limit) in [
            ("stopped-replacement-v1/boot.mrs", 256 * 1024),
            ("stopped-replacement-v1/kernel.mrp", 512 * 1024),
            ("stopped-public-inputs/system.mrs", 256 * 1024),
            ("stopped-public-inputs/release.public", 64 * 1024),
            ("stopped-public-inputs/ping.signed", 128 * 1024),
            ("stopped-public-inputs/pong.signed", 128 * 1024),
            ("stopped-public-inputs/ping.public", 64 * 1024),
            ("stopped-public-inputs/pong.public", 64 * 1024),
        ] {
            let md = protected(&volume.join(file))?;
            if !md.is_file() || md.len() == 0 || md.len() > limit { return Err(invalid()); }
        }
        Ok(Self(lock))
    }

    /// Separate opt-in operation. Success here is before any restore, after
    /// the exact exchange and both workers' checked completion and reaping.
    pub(crate) fn recover_for_registration<C: crate::stopped_fixture::StoppedCustody>(
        self, guard: C, transaction: super::super::super::placement::Transaction,
    ) -> Result<
        io::Result<(crate::RecoveredStoppedWorkloads<(crate::stopped_fixture::PlannedPair<C>, fs::File)>, [(u32, u32); 2])>,
        RetainedWorkers<(crate::hosted_recovery_probe::ApprovedBrokerLoan<C>, fs::File)>,
    > {
        let accounts = checked_fixture_accounts();
        let lease = guard.lease();
        let expected = (lease.activation(), lease.registrations(), lease.charges());
        let loan = crate::hosted_recovery_probe::ApprovedBrokerLoan::issue(guard, transaction);
        let ((loan, lock), operation) = check_placement_request((loan, self.0), accounts)?;
        Ok(operation.and_then(|()| {
            if loan.pending.get().is_some() { return Err(invalid()); }
            let plan = loan.guard.into_plan(expected.0, expected.1, expected.2)
                .map_err(|_| invalid())?;
            let recovered = crate::RecoveredStoppedWorkloads::new((plan, lock), |owner| owner.0.completed_workloads());
            Ok((recovered, accounts))
        }))
    }

    fn transaction() -> io::Result<super::super::super::placement::Transaction> {
        use std::hash::{BuildHasher, RandomState};
        use super::super::super::placement::Transaction;
        // Public transaction correlation. Authority remains the one-use loan
        // on the connection checked against this worker's pidfd.
        Transaction::new(u128::from(RandomState::new().hash_one(std::process::id())) + 1)
            .ok_or_else(invalid)
    }

    pub(crate) fn register<C: crate::stopped_fixture::StoppedCustody, R: crate::FixtureWorkloadReceiver>(
        self, guard: C, receiver: R,
    ) -> io::Result<()> {
        let (recovered, _) = self.recover_for_registration(guard, Self::transaction()?)
            .map_err(retirement_error)??;
        match receiver.receive(recovered) {
            Ok(()) => Ok(()),
            Err(crate::FixtureWorkloadError::BeforeRegistration { error, recovered }) => {
                // Drop the original pair under its original fixture lock.
                drop(recovered);
                Err(observed_error(crate::FixtureRegistrationObservation::RefusedBeforeRegistration, error))
            }
            Err(crate::FixtureWorkloadError::Backend(error)) =>
                Err(observed_error(crate::FixtureRegistrationObservation::BackendCustodyUnresolved, error)),
        }
    }

    pub(crate) fn place<C: crate::stopped_fixture::StoppedCustody>(self, guard: C) -> io::Result<()> {
        let (recovered, accounts) = self.recover_for_registration(guard, Self::transaction()?)
            .map_err(retirement_error)??;
        // The hosted path performs no registration. Keep the entire recovered
        // owner, including its lock, across the restored-volume worker pair.
        restore_volume()?;
        let (_recovered, outcome) = run_pair(recovered, accounts, Operation::CheckRestored)
            .map_err(retirement_error)?;
        outcome
    }
}

fn observed_error(observation: crate::FixtureRegistrationObservation, source: io::Error) -> io::Error {
    let kind = source.kind();
    io::Error::new(kind, std::format!("{}: {source}", observation.canonical()))
}

#[test]
fn stopped_registration_error_retains_kind_and_canonical_boundary() {
    let source = io::Error::from_raw_os_error(5);
    for (observation, label) in [
        (crate::FixtureRegistrationObservation::RefusedBeforeRegistration, "fixture:refused-before-registration"),
        (crate::FixtureRegistrationObservation::BackendCustodyUnresolved, "fixture:backend-custody-unresolved"),
    ] {
        let error = observed_error(observation, io::Error::from_raw_os_error(source.raw_os_error().unwrap()));
        assert_eq!(error.kind(), source.kind());
        assert!(std::format!("{error}").starts_with(label));
    }
}

// Successful cleanup after an uncertain stop cannot attest the missed phase.
fn retirement_error<C>(retained: RetainedWorkers<C>) -> io::Error {
    match retained.retry() {
        Ok((_owner, Ok(()))) => io::Error::other("worker retirement required a retry"),
        Ok((_owner, Err(original))) => original,
        Err(_) => io::Error::other("worker custody retained"),
    }
}

pub(crate) fn place_owned<C: crate::stopped_fixture::StoppedCustody>(
    capacity: C, transaction: super::super::super::placement::Transaction,
) -> Result<PairRun<(crate::hosted_recovery_probe::ApprovedBrokerLoan<C>, fs::File)>, (C, io::Error)> {
    let lock = match fixture_lock() {
        Ok(lock) => lock,
        Err(error) => return Err((capacity, error)),
    };
    let loan = crate::hosted_recovery_probe::ApprovedBrokerLoan::issue(capacity, transaction);
    Ok(exercise_recovery_fixture(loan, lock, check_placement_request))
}

fn exercise_recovery_fixture<C>(
    capacity: C, lock: fs::File,
    recover: impl FnOnce((C, fs::File), [(u32, u32); 2]) -> PairRun<(C, fs::File)>,
) -> PairRun<(C, fs::File)> {
    let accounts = checked_fixture_accounts();
    // Retain the lock through worker retirement and the restored-volume check.
    let (custody, operation) = recover((capacity, lock), accounts)?;
    if let Err(error) = operation.and_then(|()| restore_volume()) {
        return Ok((custody, Err(error)));
    }
    run_pair(custody, accounts, Operation::CheckRestored)
}

fn checked_fixture_accounts() -> [(u32, u32); 2] {
    checked_fixture_accounts_for(Operation::Recover)
}

fn checked_fixture_accounts_for(operation: Operation) -> [(u32, u32); 2] {
    let accounts = super::super::super::fixture_accounts(&fs::read_to_string("/etc/passwd").unwrap()).unwrap();
    let policy = Path::new("/var/lib/mrml-owner/owner-selection.txt");
    let md = protected(&policy).unwrap();
    assert!(md.is_file() && md.len() < 2048);
    assert_eq!(mrml_crypto::Sha256::digest(&fs::read(policy).unwrap()), operation.selection());
    let exe = env::current_exe().unwrap();
    let md = protected(&exe).unwrap();
    let running = fs::metadata("/proc/self/exe").unwrap();
    assert_eq!((md.dev(), md.ino()), (running.dev(), running.ino()));
    assert!(protected(Path::new("/usr/bin/sqlite3")).unwrap().is_file());
    let volume = protected(Path::new("/var/lib/mrml-volume")).unwrap();
    assert_eq!((volume.gid(), volume.mode() & 0o7777), (accounts[1].1, 0o750));
    for file in [
        "volume.bin", "stopped-replacement-v1/boot.mrs", "stopped-replacement-v1/kernel.mrp",
        "stopped-public-inputs/system.mrs", "stopped-public-inputs/release.public",
        "stopped-public-inputs/ping.signed", "stopped-public-inputs/pong.signed",
        "stopped-public-inputs/ping.public", "stopped-public-inputs/pong.public",
    ] {
        assert!(protected(&Path::new("/var/lib/mrml-volume").join(file)).unwrap().is_file());
    }
    let journal = fs::symlink_metadata("/var/lib/mrml-broker").unwrap();
    assert!(journal.is_dir());
    assert_eq!((journal.uid(), journal.gid(), journal.mode() & 0o7777), (accounts[0].0, accounts[0].1, 0o700));
    check_cases(&CASES);
    accounts
}
