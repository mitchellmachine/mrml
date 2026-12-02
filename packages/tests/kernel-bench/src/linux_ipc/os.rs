//! Linux x86-64 fixture-only OS boundary. Both mapped peers run this executable.
use std::ffi::{c_char, c_int, c_void};
use std::fs::File;
use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::ptr::NonNull;
use std::sync::atomic::{AtomicU64, Ordering};

unsafe extern "C" {
    fn socketpair(domain: c_int, kind: c_int, protocol: c_int, fds: *mut c_int) -> c_int;
    fn memfd_create(name: *const c_char, flags: u32) -> c_int;
    fn fcntl(fd: c_int, command: c_int, ...) -> c_int;
    fn mmap(
        addr: *mut c_void,
        size: usize,
        prot: c_int,
        flags: c_int,
        fd: c_int,
        off: i64,
    ) -> *mut c_void;
    fn munmap(addr: *mut c_void, size: usize) -> c_int;
}

pub fn packet_pair() -> io::Result<(File, File)> {
    let mut fds = [-1; 2];
    // SAFETY: Linux writes exactly two fresh descriptors into the two-element array on success.
    if unsafe { socketpair(1, 5 | 0o2000000, 0, fds.as_mut_ptr()) } < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: Each successful SOCK_SEQPACKET descriptor is unique and transferred exactly once.
    Ok(unsafe { (File::from_raw_fd(fds[0]), File::from_raw_fd(fds[1])) })
}

const SLOTS: usize = 8;
const WORDS: usize = 2 * SLOTS * 2;
type Page = [AtomicU64; WORDS];
const SIZE: usize = std::mem::size_of::<Page>();
const SEALS: c_int = 1 | 2 | 4; // SEAL_SEAL, SEAL_SHRINK, SEAL_GROW

pub fn shared_file() -> io::Result<File> {
    // SAFETY: The name is NUL-terminated. The fresh memfd is private and close-on-exec.
    let fd = unsafe { memfd_create(c"linux-ipc-baseline".as_ptr(), 1 | 2) };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: memfd_create returned one fresh descriptor owned by this caller.
    let file = File::from(unsafe { OwnedFd::from_raw_fd(fd) });
    file.set_len(SIZE as u64)?;
    // SAFETY: F_ADD_SEALS takes a scalar bitmask on a live owned descriptor.
    if unsafe { fcntl(fd, 1033, SEALS) } < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(file)
}

pub struct Queue(NonNull<Page>);

impl Queue {
    pub fn map(file: &File) -> io::Result<Self> {
        // SAFETY: F_GET_SEALS takes no third argument and the borrowed file stays live.
        let seals = unsafe { fcntl(file.as_raw_fd(), 1034) };
        if seals < 0 || seals & SEALS != SEALS || file.metadata()?.len() != SIZE as u64 {
            return Err(io::Error::other("expected a size-sealed queue"));
        }
        // SAFETY: Linux selects an aligned mapping of the sealed file. Both peers use atomic words exclusively.
        let p = unsafe { mmap(std::ptr::null_mut(), SIZE, 3, 1, file.as_raw_fd(), 0) };
        if p as isize == -1 {
            return Err(io::Error::last_os_error());
        }
        Ok(Self(
            NonNull::new(p.cast()).expect("Linux returned a null mapping"),
        ))
    }
    fn words(&self) -> &Page {
        // SAFETY: This aligned mapping lives until Drop, has space for Page and supports all atomic bit patterns.
        unsafe { self.0.as_ref() }
    }
    fn index(reply: bool, sequence: u64) -> usize {
        (usize::from(reply) * SLOTS + sequence as usize % SLOTS) * 2
    }
    pub fn put(&self, reply: bool, sequence: u64, record: &[u8]) {
        let pos = Self::index(reply, sequence);
        let words = self.words();
        words[pos + 1].store(
            u64::from_ne_bytes(record[8..].try_into().unwrap()),
            Ordering::Relaxed,
        );
        words[pos].store(
            u64::from_ne_bytes(record[..8].try_into().unwrap()),
            Ordering::Release,
        );
    }
    pub fn get(&self, reply: bool, sequence: u64, record: &mut [u8]) {
        let pos = Self::index(reply, sequence);
        let words = self.words();
        record[..8].copy_from_slice(&words[pos].load(Ordering::Acquire).to_ne_bytes());
        record[8..].copy_from_slice(&words[pos + 1].load(Ordering::Relaxed).to_ne_bytes());
    }
}
impl Drop for Queue {
    fn drop(&mut self) {
        // SAFETY: This instance owns this mapping, and its borrowed atomic references cannot outlive it.
        unsafe {
            munmap(self.0.as_ptr().cast(), SIZE);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn queue_requires_fixed_storage_and_keeps_directions_separate() {
        assert!(Queue::map(&File::open("/dev/null").unwrap()).is_err());
        let file = shared_file().unwrap();
        assert!(file.set_len(0).is_err());
        assert!(file.set_len((SIZE + 1) as u64).is_err());
        let writer = Queue::map(&file).unwrap();
        let reader = Queue::map(&file).unwrap();
        for sequence in 0..16 {
            let request = [sequence as u8; 16];
            let reply = [sequence as u8 ^ 0x5a; 16];
            writer.put(false, sequence, &request);
            reader.put(true, sequence, &reply);
            let mut got = [0; 16];
            reader.get(false, sequence, &mut got);
            assert_eq!(got, request);
            writer.get(true, sequence, &mut got);
            assert_eq!(got, reply);
        }
    }
}
