//! Fixed, one-use client/server protocol for the disposable recovery fixture.
//! The owner must connect the two processes exclusively before passing the
//! streams. Neither a frame nor its public activation binding proves identity.
extern crate std;

use mrml_storage::{AUTHORITY_RECOVERY_STATE_BYTES, AuthorityRecoveryStateStore};
use std::cell::RefCell;
use std::io::{self, Read, Write};

type State = [u8; AUTHORITY_RECOVERY_STATE_BYTES];
const MAGIC: &[u8; 8] = b"MRMLJBR1";
const LOAD: u8 = 1;
const ADVANCE: u8 = 2;
const OK: u8 = 0;

#[cfg(feature = "stopped-replacement-fixture")]
pub(crate) mod operation { include!("broker_owner_operation.rs"); }

#[cfg(feature = "stopped-replacement-fixture")]
pub(crate) mod placement { include!("broker_placement_request.rs"); }

fn invalid() -> io::Error {
    io::Error::other("fixture journal refused or unavailable")
}

pub(crate) struct BrokerJournal<R, W> {
    binding: [u8; 40],
    session: RefCell<Option<(R, W)>>,
    loaded: RefCell<Option<State>>,
}

impl<R: Read, W: Write> BrokerJournal<R, W> {
    pub(crate) fn new(binding: [u8; 40], reply: R, request: W) -> Self {
        Self {
            binding,
            session: RefCell::new(Some((reply, request))),
            loaded: RefCell::new(None),
        }
    }

    fn header(&self, output: &mut W, op: u8) -> io::Result<()> {
        output.write_all(MAGIC)?;
        output.write_all(&[op])?;
        output.write_all(&self.binding)
    }

    fn reply(input: &mut R, op: u8) -> io::Result<()> {
        let mut header = [0; 10];
        input.read_exact(&mut header)?;
        if &header[..8] != MAGIC || header[8..] != [op, OK] {
            return Err(invalid());
        }
        Ok(())
    }
}

impl<R: Read, W: Write> AuthorityRecoveryStateStore for BrokerJournal<R, W> {
    type Error = io::Error;

    fn load_authenticated(&self, output: &mut State) -> io::Result<()> {
        output.fill(0);
        let mut slot = self.session.try_borrow_mut().map_err(|_| invalid())?;
        let (mut input, mut request) = slot.take().ok_or_else(invalid)?;
        let mut loaded = self.loaded.try_borrow_mut().map_err(|_| invalid())?;
        if loaded.take().is_some() {
            return Err(invalid());
        }
        self.header(&mut request, LOAD)?;
        request.flush()?;
        Self::reply(&mut input, LOAD)?;
        let mut state = [0; AUTHORITY_RECOVERY_STATE_BYTES];
        input.read_exact(&mut state)?;
        *loaded = Some(state);
        *output = state;
        *slot = Some((input, request));
        Ok(())
    }

    fn compare_and_store(&mut self, expected: &State, replacement: &State) -> io::Result<()> {
        let (mut input, mut request) = self.session.get_mut().take().ok_or_else(invalid)?;
        if self.loaded.get_mut().take().as_ref() != Some(expected) {
            return Err(invalid());
        }
        self.header(&mut request, ADVANCE)?;
        request.write_all(expected)?;
        request.write_all(replacement)?;
        request.flush()?;
        Self::reply(&mut input, ADVANCE)
    }
}

// Only the already-open, single-record durable store is accessible. The server
// pins both legal states; a recovery process cannot select another transition.
pub(crate) fn serve(
    mut input: impl Read,
    mut output: impl Write,
    binding: &[u8; 40],
    store: &mut impl AuthorityRecoveryStateStore,
    old: &State,
    next: &State,
) -> io::Result<()> {
    let loaded = serve_load(&mut input, &mut output, binding, store)?;
    expect_header(&mut input, binding, ADVANCE)?;
    let mut expected = [0; AUTHORITY_RECOVERY_STATE_BYTES];
    let mut replacement = [0; AUTHORITY_RECOVERY_STATE_BYTES];
    input.read_exact(&mut expected)?;
    input.read_exact(&mut replacement)?;
    if &expected != old || expected != loaded || &replacement != next {
        return Err(invalid());
    }
    store.compare_and_store(&expected, &replacement).map_err(|_| invalid())?;
    output.write_all(MAGIC)?;
    output.write_all(&[ADVANCE, OK])?;
    output.flush()
}

fn expect_header(input: &mut impl Read, binding: &[u8; 40], operation: u8) -> io::Result<()> {
    let mut header = [0; 49];
    input.read_exact(&mut header)?;
    if &header[..8] != MAGIC || header[8] != operation || &header[9..] != binding { return Err(invalid()); }
    Ok(())
}

fn serve_load(input: &mut impl Read, output: &mut impl Write, binding: &[u8; 40],
              store: &mut impl AuthorityRecoveryStateStore) -> io::Result<State> {
    expect_header(input, binding, LOAD)?;
    let mut loaded = [0; AUTHORITY_RECOVERY_STATE_BYTES];
    store.load_authenticated(&mut loaded).map_err(|_| invalid())?;
    output.write_all(MAGIC)?;
    output.write_all(&[LOAD, OK])?;
    output.write_all(&loaded)?;
    output.flush()?;
    Ok(loaded)
}

#[cfg(feature = "stopped-replacement-fixture")]
pub(crate) fn serve_restored_record(
    mut input: impl Read,
    mut output: impl Write,
    binding: &[u8; 40],
    store: &mut impl AuthorityRecoveryStateStore,
    committed: &State,
) -> io::Result<()> {
    let loaded = serve_load(&mut input, &mut output, binding, store)?;
    if &loaded != committed || input.read(&mut [0; 1])? != 0 {
        return Err(invalid());
    }
    Ok(())
}

#[test]
fn truncated_read_disables_commit_and_clears_output() {
    let mut journal =
        BrokerJournal::new([1; 40], &b"MRMLJBR1\x01\x00short"[..], std::vec::Vec::new());
    let mut state = [99; AUTHORITY_RECOVERY_STATE_BYTES];
    assert!(journal.load_authenticated(&mut state).is_err());
    assert_eq!(state, [0; AUTHORITY_RECOVERY_STATE_BYTES]);
    assert!(journal.compare_and_store(&state, &state).is_err());
}

#[test]
fn lost_commit_reply_never_reuses_the_session() {
    use std::io::Cursor;
    let state = [7; AUTHORITY_RECOVERY_STATE_BYTES];
    let mut replies = std::vec::Vec::from(&b"MRMLJBR1\x01\x00"[..]);
    replies.extend_from_slice(&state);
    // The server may have committed before the connection was lost.
    let mut requests = std::vec::Vec::new();
    let mut client = BrokerJournal::new([3; 40], Cursor::new(replies), &mut requests);
    let mut old = [0; AUTHORITY_RECOVERY_STATE_BYTES];
    client.load_authenticated(&mut old).unwrap();
    assert_eq!(old, state);
    let next = [8; AUTHORITY_RECOVERY_STATE_BYTES];
    assert!(client.compare_and_store(&old, &next).is_err());
    assert!(client.compare_and_store(&old, &next).is_err());
    assert!(client.load_authenticated(&mut old).is_err());
    assert_eq!(old, [0; AUTHORITY_RECOVERY_STATE_BYTES]);
    drop(client);
    assert_eq!(requests.len(), 2 * 49 + 2 * AUTHORITY_RECOVERY_STATE_BYTES);
}

// Read the fixture owner's fixed local accounts. Numeric launch arguments must
// never select an arbitrary account. Reject duplicate names and UID aliases.
fn fixture_accounts(passwd: &str) -> io::Result<[(u32, u32); 2]> {
    let mut pair = [None; 2];
    for line in passwd.lines() {
        let mut fields = line.split(':');
        let slot = match fields.next() {
            Some("mrml-journal") => 0,
            Some("mrml-recovery") => 1,
            _ => continue,
        };
        let _password_field = fields.next();
        let uid = fields
            .next()
            .and_then(|s| s.parse::<u32>().ok())
            .filter(|n| *n != 0);
        let gid = fields
            .next()
            .and_then(|s| s.parse::<u32>().ok())
            .filter(|n| *n != 0);
        if fields.nth(2) != Some("/usr/bin/nologin")
            || fields.next().is_some()
            || pair[slot]
                .replace((uid.ok_or_else(invalid)?, gid.ok_or_else(invalid)?))
                .is_some()
        {
            return Err(invalid());
        }
    }
    let [Some(a), Some(b)] = pair else {
        return Err(invalid());
    };
    if a.0 == b.0 || a.1 == b.1 {
        return Err(invalid());
    }
    for (uid, _) in [a, b] {
        if passwd
            .lines()
            .filter(|s| s.split(':').nth(2).and_then(|n| n.parse::<u32>().ok()) == Some(uid))
            .count()
            != 1
        {
            return Err(invalid());
        }
    }
    Ok([a, b])
}

#[test]
fn exact_fixture_accounts_reject_absence_aliases_and_login_accounts() {
    let broker = "mrml-journal:x:969:969::/:/usr/bin/nologin";
    let recovery = "mrml-recovery:x:968:968::/:/usr/bin/nologin";
    let selected = std::format!("{broker}\n{recovery}");
    assert_eq!(
        fixture_accounts(&selected).unwrap(),
        [(969, 969), (968, 968)]
    );
    assert!(fixture_accounts(recovery).is_err());
    for invalid_pair in [
        std::format!("{selected}\nother:x:969:100::/:/bin/sh"),
        std::format!("{selected}\n{broker}"),
        selected.replace("968:968", "0:968"),
        selected.replace("968:968", "968:969"),
        selected.replace("/usr/bin/nologin", "/bin/sh"),
    ] {
        assert!(fixture_accounts(&invalid_pair).is_err());
    }
}

// Only the fixture owner supplies the pidfd and IDs. Both participants use the
// same PID namespace and trusted procfs. A numeric PID or socket path alone
// cannot identify a peer after exit and PID reuse.
#[cfg(target_os = "linux")]
pub(crate) mod linux {
    use super::std::os::fd::AsRawFd;
    use super::std::os::linux::process::PidFd;
    use super::std::os::unix::net::UnixStream;
    use super::std::{fs, io, time::Duration};
    use super::{BrokerJournal, State, invalid, serve};
    use mrml_storage::AuthorityRecoveryStateStore;

    pub(crate) struct Peer<'a> {
        pub(crate) process: &'a PidFd,
        pub(crate) uid: u32,
        pub(crate) gid: u32,
    }

    impl Peer<'_> {
        fn observation(&self) -> io::Result<[u8; 12]> {
            if self.uid == 0 || self.gid == 0 {
                return Err(invalid());
            }
            let info = fs::read_to_string(super::std::format!(
                "/proc/self/fdinfo/{}",
                self.process.as_raw_fd()
            ))?;
            let mut ids = info.lines().filter_map(|s| s.strip_prefix("Pid:"));
            let pid = ids
                .next()
                .and_then(|s| s.trim().parse::<i32>().ok())
                .filter(|p| *p > 1)
                .ok_or_else(invalid)?;
            if ids.next().is_some() {
                return Err(invalid());
            }
            let mut record = [0; 12];
            record[..4].copy_from_slice(&pid.to_le_bytes());
            record[4..8].copy_from_slice(&self.uid.to_le_bytes());
            record[8..].copy_from_slice(&self.gid.to_le_bytes());
            Ok(record)
        }
    }

    pub(crate) mod driver {
        include!("broker_process_driver.rs");
    }

    pub(crate) struct VerifiedStream(UnixStream);

    impl VerifiedStream {
        pub(crate) fn check(stream: UnixStream, owner_selected: Peer<'_>) -> io::Result<Self> {
            Self::with_observation(stream, || owner_selected.observation())
        }

        // Called only with a direct held pidfd or by the private process driver
        // over a one-use channel to its authenticated, supervising root parent.
        fn with_observation(
            stream: UnixStream,
            observe: impl FnOnce() -> io::Result<[u8; 12]>,
        ) -> io::Result<Self> {
            let credentials = stream.peer_cred()?;
            let pid = credentials.pid.filter(|p| *p > 1).ok_or_else(invalid)?;
            let record = observe()?;
            if credentials.uid == 0
                || credentials.gid == 0
                || record[..4] != pid.to_le_bytes()
                || record[4..8] != credentials.uid.to_le_bytes()
                || record[8..] != credentials.gid.to_le_bytes()
            {
                return Err(invalid());
            }
            // The stopped fixture verifies the full signed release before its first load.
            let read_limit = if cfg!(feature = "stopped-replacement-fixture") { 60 } else { 5 };
            stream.set_read_timeout(Some(Duration::from_secs(read_limit)))?;
            stream.set_write_timeout(Some(Duration::from_secs(5)))?;
            Ok(Self(stream))
        }

        pub(crate) fn journal(
            self,
            binding: [u8; 40],
        ) -> io::Result<BrokerJournal<UnixStream, UnixStream>> {
            Ok(BrokerJournal::new(binding, self.0.try_clone()?, self.0))
        }

        #[cfg(feature = "stopped-replacement-fixture")]
        pub(crate) fn serve_restored(self, binding: &[u8; 40], store: &mut impl AuthorityRecoveryStateStore,
                                     committed: &State) -> io::Result<()> {
            super::serve_restored_record(self.0.try_clone()?, self.0, binding, store, committed)
        }

        pub(crate) fn serve_record(
            self,
            binding: &[u8; 40],
            store: &mut impl AuthorityRecoveryStateStore,
            old: &State,
            next: &State,
        ) -> io::Result<()> {
            serve(self.0.try_clone()?, self.0, binding, store, old, next)
        }
    }
}
