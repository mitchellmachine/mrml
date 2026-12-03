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
    fn only_selected_live_child_matches_the_connected_stream() -> io::Result<()> {
        let owner = fs::metadata("/proc/self")?;
        let (uid, gid) = (owner.uid(), owner.gid());
        assert!(uid != 0 && gid != 0);
        let name = std::format!("mrml-config-peer-check-{}", std::process::id());
        let address = SocketAddr::from_abstract_name(name.as_bytes())?;
        let listener = UnixListener::bind_addr(&address)?;
        listener.set_nonblocking(true)?;
        let mut child = Command::new(std::env::current_exe()?)
            .args(["--exact", CHILD, "--ignored", "-Z", "unstable-options",
                   "--force-run-in-process", "--test-threads=1"])
            .env_clear().env(ADDRESS, name).create_pidfd(true).spawn()?;
        let result = (|| -> io::Result<()> {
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
            // Both ends of this control were created by the parent (same UID/GID).
            let (other, _remote) = UnixStream::pair()?;
            assert!(VerifiedStream::check(other, selected()).is_err());
            assert!(VerifiedStream::check(stream.try_clone()?, Peer { uid: 0, ..selected() }).is_err());
            let mut checked = VerifiedStream::check(stream.try_clone()?, selected())?;
            checked.0.write_all(&[1])?;
            assert!(child.wait()?.success());
            // The socket still records the original peer credentials, but the held
            // pidfd no longer identifies a live process.
            let retired = Peer { process: child.pidfd()?, uid, gid };
            assert!(VerifiedStream::check(stream, retired).is_err());
            Ok(())
        })();
        if child.try_wait()?.is_none() {
            let _ = child.kill();
            child.wait()?;
        }
        result
    }
}
