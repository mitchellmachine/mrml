//! Direct pidfd check for the hosted Linux recovery fixture. The process owner
//! selects the child and its non-root credentials before checking the stream.
extern crate std;

use std::os::fd::AsRawFd;
use std::os::linux::process::PidFd;
use std::os::unix::net::UnixStream;
use std::{fs, io, time::Duration};

fn invalid() -> io::Error {
    io::Error::other("fixture journal refused or unavailable")
}

struct Peer<'a> {
    process: &'a PidFd,
    uid: u32,
    gid: u32,
}

struct VerifiedStream(UnixStream);

impl VerifiedStream {
    fn check(stream: UnixStream, owner_selected: Peer<'_>) -> io::Result<Self> {
        let credentials = stream.peer_cred()?;
        let pid = credentials.pid.filter(|p| *p > 1).ok_or_else(invalid)?;
        if owner_selected.uid == 0
            || owner_selected.gid == 0
            || credentials.uid != owner_selected.uid
            || credentials.gid != owner_selected.gid
        {
            return Err(invalid());
        }
        // Read after getting peer credentials. A dead pidfd reports -1,
        // even if Linux has assigned its old PID to another process.
        let info = fs::read_to_string(std::format!(
            "/proc/self/fdinfo/{}",
            owner_selected.process.as_raw_fd()
        ))?;
        let mut ids = info.lines().filter_map(|s| s.strip_prefix("Pid:"));
        if ids.next().and_then(|s| s.trim().parse::<i32>().ok()) != Some(pid)
            || ids.next().is_some()
        {
            return Err(invalid());
        }
        stream.set_read_timeout(Some(Duration::from_secs(5)))?;
        stream.set_write_timeout(Some(Duration::from_secs(5)))?;
        Ok(Self(stream))
    }
}

mod tests {
    use super::*;
    use std::io::{Read, Write};
    use std::os::linux::{net::SocketAddrExt, process::{ChildExt, CommandExt}};
    use std::os::unix::{fs::MetadataExt, net::{SocketAddr, UnixListener}};
    use std::process::Command;
    use std::time::Instant;

    const CHILD: &str = "hosted_recovery_probe::peer::tests::connected_child";
    const ADDRESS: &str = "MRML_TEST_RECOVERY_PEER_ADDRESS";
    const LIMIT: Duration = Duration::from_secs(10);

    #[test]
    #[ignore = "private child of the unprivileged peer identity test"]
    fn connected_child() -> io::Result<()> {
        let name = std::env::var(ADDRESS).map_err(|_| invalid())?;
        let address = SocketAddr::from_abstract_name(name.as_bytes())?;
        let mut socket = UnixStream::connect_addr(&address)?;
        socket.set_read_timeout(Some(LIMIT))?;
        let mut done = [0];
        socket.read_exact(&mut done)?;
        assert_eq!(done, [1]);
        Ok(())
    }

    #[test]
    #[ignore = "requires an unprivileged Linux host process with pidfd support"]
    fn only_selected_live_child_matches_the_connected_stream() -> Result<(), std::boxed::Box<dyn std::error::Error>> {
        let owner = fs::metadata("/proc/self")?;
        let (uid, gid) = (owner.uid(), owner.gid());
        assert!(uid != 0 && gid != 0);
        let name = std::format!("mrml-config-peer-check-{}", std::process::id());
        let address = SocketAddr::from_abstract_name(name.as_bytes())?;
        let listener = UnixListener::bind_addr(&address)?;
        listener.set_nonblocking(true)?;
        // Reuse the exact same unprivileged child entry for a normal exit and
        // for an interrupted operation with a live child to stop.
        for stop_early in [false, true] {
            let mut child = Command::new(std::env::current_exe()?)
                .args(["--exact", CHILD, "--ignored", "-Z", "unstable-options",
                       "--force-run-in-process", "--test-threads=1"])
                .env_clear().env(ADDRESS, &name).create_pidfd(true).spawn()?;
            let mut held_stream = None;
            let operation = (|| -> io::Result<()> {
                let deadline = Instant::now() + LIMIT;
                let stream = loop {
                    match listener.accept() {
                        Ok((stream, _)) => break stream,
                        Err(e) if e.kind() == io::ErrorKind::WouldBlock && Instant::now() < deadline => {
                            if child.try_wait()?.is_some() { return Err(invalid()); }
                            std::thread::sleep(Duration::from_millis(10));
                        }
                        Err(e) => return Err(e),
                    }
                };
                let held = child.pidfd()?;
                let selected = || Peer { process: held, uid, gid };
                let (other, _remote) = UnixStream::pair()?;
                if VerifiedStream::check(other, selected()).is_ok()
                    || VerifiedStream::check(stream.try_clone()?, Peer { uid: 0, ..selected() }).is_ok()
                {
                    return Err(invalid());
                }
                let mut checked = VerifiedStream::check(stream.try_clone()?, selected())?;
                if stop_early {
                    // Keep the socket open. This child is still waiting for its reply.
                    held_stream = Some(checked);
                    return Err(io::ErrorKind::Interrupted.into());
                }
                checked.0.write_all(&[1])?;
                if !wait_until(&mut child, deadline)?.success() { return Err(invalid()); }
                let retired = Peer { process: child.pidfd()?, uid, gid };
                if VerifiedStream::check(stream, retired).is_ok() { return Err(invalid()); }
                Ok(())
            })();
            let stopped_control = held_stream.is_some();
            let (status, operation) = if stopped_control {
                // An expired observation must hand the same child back for cleanup.
                let retained = settle(child, operation, false, Instant::now()).unwrap_err();
                let timed_out = retained.cleanup.kind() == io::ErrorKind::TimedOut;
                let result = retained.retry()?;
                if !timed_out { return Err(invalid().into()); }
                result
            } else {
                settle(child, operation, true, Instant::now() + LIMIT)?
            };
            if stopped_control {
                use std::os::unix::process::ExitStatusExt;
                assert_eq!(status.signal(), Some(9));
                assert_eq!(operation.unwrap_err().kind(), io::ErrorKind::Interrupted);
            } else {
                operation?;
                assert!(status.success());
            }
        }
        Ok(())
    }

    fn wait_until(child: &mut std::process::Child, deadline: Instant) -> io::Result<std::process::ExitStatus> {
        loop {
            if let Some(status) = child.try_wait()? { return Ok(status); }
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() { return Err(io::ErrorKind::TimedOut.into()); }
            std::thread::sleep(remaining.min(Duration::from_millis(10)));
        }
    }

    #[derive(Debug)]
    struct RetainedPeer {
        child: std::process::Child,
        operation: io::Result<()>,
        cleanup: io::Error,
    }

    impl std::fmt::Display for RetainedPeer {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            write!(f, "reaping peer {}: {}", self.child.id(), self.cleanup)
        }
    }

    impl std::error::Error for RetainedPeer {}

    type Retirement = Result<(std::process::ExitStatus, io::Result<()>), RetainedPeer>;

    impl RetainedPeer {
        fn retry(self) -> Retirement {
            settle(self.child, self.operation, true, Instant::now() + LIMIT)
        }
    }

    fn settle(mut child: std::process::Child, operation: io::Result<()>, stop: bool, deadline: Instant) -> Retirement {
        let observed = (|| {
            if let Some(status) = child.try_wait()? { return Ok(status); }
            if stop { child.kill()?; }
            wait_until(&mut child, deadline)
        })();
        match observed {
            Ok(status) => Ok((status, operation)),
            Err(cleanup) => Err(RetainedPeer { child, operation, cleanup }),
        }
    }
}
