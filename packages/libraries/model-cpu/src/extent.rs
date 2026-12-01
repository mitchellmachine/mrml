//! Checked read-only extents from an already-owned backing object.
use mrml_crypto::Sha256;

pub const PAGE_BYTES: usize = 65536;
pub const MAX_BYTES: u64 = 1 << 30;
pub type Digest = [u8; 32];
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    Size,
    Workspace,
    Range,
    Io,
    Integrity,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Identity {
    pub bytes: u64,
    pub sha256: Digest,
}
impl Identity {
    pub fn pages(self) -> Result<usize, Error> {
        if self.bytes == 0 || self.bytes > MAX_BYTES {
            return Err(Error::Size);
        }
        Ok(self.bytes.div_ceil(PAGE_BYTES as u64) as usize)
    }
}
/// No path lookup or authority acquisition. Short reads are errors.
pub trait Backing {
    /// Revalidate the live read grant here for revocable sources. The reader
    /// calls this even on cache hits, before it releases any cached bytes.
    fn byte_len(&self) -> Result<u64, Error>;
    fn read_at(&mut self, offset: u64, out: &mut [u8]) -> Result<usize, Error>;
}
impl<S: Backing + ?Sized> Backing for &mut S {
    fn byte_len(&self) -> Result<u64, Error> {
        (**self).byte_len()
    }
    fn read_at(&mut self, offset: u64, out: &mut [u8]) -> Result<usize, Error> {
        (**self).read_at(offset, out)
    }
}
impl Backing for &[u8] {
    fn byte_len(&self) -> Result<u64, Error> {
        Ok(self.len() as u64)
    }
    fn read_at(&mut self, offset: u64, out: &mut [u8]) -> Result<usize, Error> {
        let start = usize::try_from(offset).map_err(|_| Error::Range)?;
        let end = start.checked_add(out.len()).ok_or(Error::Range)?;
        out.copy_from_slice(self.get(start..end).ok_or(Error::Range)?);
        Ok(out.len())
    }
}
pub struct Reader<'a, S> {
    source: S,
    identity: Identity,
    index: &'a mut [Digest],
    page: &'a mut [u8; PAGE_BYTES],
    resident: Option<usize>,
}
impl<'a, S: Backing> Reader<'a, S> {
    /// Identity is supplied independently of the backing. Private per-page
    /// hashes are usable only after the entire stream matches that identity.
    pub fn open(
        source: S,
        identity: Identity,
        index: &'a mut [Digest],
        page: &'a mut [u8; PAGE_BYTES],
    ) -> Result<Self, Error> {
        if index.len() != identity.pages()? {
            return Err(Error::Workspace);
        }
        if source.byte_len()? != identity.bytes {
            return Err(Error::Size);
        }
        let mut r = Self {
            source,
            identity,
            index,
            page,
            resident: None,
        };
        let mut whole = Sha256::new();
        for n in 0..r.index.len() {
            let len = r.fetch(n)?;
            whole.update(&r.page[..len]);
            r.index[n] = Sha256::digest(&r.page[..len]);
        }
        if whole.finalize() != identity.sha256 {
            return Err(Error::Integrity);
        }
        if r.source.byte_len()? != identity.bytes {
            return Err(Error::Size);
        }
        Ok(r)
    }
    pub fn identity(&self) -> Identity {
        self.identity
    }
    fn fetch(&mut self, n: usize) -> Result<usize, Error> {
        self.resident = None;
        let at = n as u64 * PAGE_BYTES as u64;
        let len = (self.identity.bytes - at).min(PAGE_BYTES as u64) as usize;
        if self.source.read_at(at, &mut self.page[..len])? != len {
            return Err(Error::Io);
        }
        Ok(len)
    }
    fn copy(&mut self, offset: u64, out: &mut [u8]) -> Result<(), Error> {
        let end = offset.checked_add(out.len() as u64).ok_or(Error::Range)?;
        if end > self.identity.bytes {
            return Err(Error::Range);
        }
        if self.source.byte_len()? != self.identity.bytes {
            return Err(Error::Size);
        }
        let mut written = 0;
        while written < out.len() {
            let pos = offset as usize + written;
            let n = pos / PAGE_BYTES;
            if self.resident != Some(n) {
                let len = self.fetch(n)?;
                if Sha256::digest(&self.page[..len]) != self.index[n] {
                    return Err(Error::Integrity);
                }
                self.resident = Some(n);
            }
            let start = pos % PAGE_BYTES;
            let count = (PAGE_BYTES - start).min(out.len() - written);
            out[written..written + count].copy_from_slice(&self.page[start..start + count]);
            written += count;
        }
        Ok(())
    }
    /// At most one page per request. A request may cross a boundary. No
    /// partial contents survive a failed request, including a late I/O error.
    pub fn read_exact(&mut self, offset: u64, out: &mut [u8]) -> Result<(), Error> {
        // Reject an oversized caller buffer before touching it: error handling
        // must also stay within the per-request work bound.
        if out.len() > PAGE_BYTES {
            return Err(Error::Range);
        }
        let result = self.copy(offset, out);
        if result.is_err() {
            out.fill(0);
            self.resident = None;
        }
        result
    }
}
impl<S> Drop for Reader<'_, S> {
    fn drop(&mut self) {
        self.index.fill([0; 32]);
        self.page.fill(0);
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    use core::cell::Cell;
    #[test]
    fn verifies_identity_and_bounds() {
        let mut data = [42; PAGE_BYTES + 3];
        data[PAGE_BYTES..].copy_from_slice(b"end");
        let id = Identity {
            bytes: data.len() as u64,
            sha256: Sha256::digest(&data),
        };
        let mut page = [0; PAGE_BYTES];
        let mut index = [[0; 32]; 2];
        let mut out = [0; 4];
        let mut r = Reader::open(data.as_slice(), id, &mut index, &mut page).unwrap();
        r.read_exact(PAGE_BYTES as u64 - 1, &mut out).unwrap();
        assert_eq!(&out, b"*end");
        r.read_exact(id.bytes, &mut []).unwrap();
        for o in [id.bytes - 2, u64::MAX] {
            assert_eq!(r.read_exact(o, &mut out), Err(Error::Range));
            assert_eq!(out, [0; 4]);
        }
        let mut long = [1; PAGE_BYTES + 1];
        assert_eq!(r.read_exact(0, &mut long), Err(Error::Range));
        assert!(long.iter().all(|&byte| byte == 1));
        drop(r);
        assert!(page.iter().all(|&v| v == 0));
        assert_eq!(index, [[0; 32]; 2]);
        assert!(matches!(
            Reader::open(
                data.as_slice(),
                Identity {
                    sha256: [0; 32],
                    ..id
                },
                &mut index,
                &mut page
            ),
            Err(Error::Integrity)
        ));
        assert!(matches!(
            Reader::open(data.as_slice(), id, &mut index[..1], &mut page),
            Err(Error::Workspace)
        ));
        assert_eq!(
            Identity {
                bytes: u64::MAX,
                ..id
            }
            .pages(),
            Err(Error::Size)
        );
    }
    #[test]
    fn partial_read_or_changed_backing_clears_output() {
        struct Input<'a>(&'a [u8], &'a Cell<u8>);
        impl Backing for Input<'_> {
            fn byte_len(&self) -> Result<u64, Error> {
                self.0.byte_len()
            }
            fn read_at(&mut self, at: u64, out: &mut [u8]) -> Result<usize, Error> {
                let n = self.0.read_at(at, out)?;
                if at != 0 {
                    match self.1.get() {
                        1 => out[0] ^= 1,
                        2 => return Ok(n - 1),
                        _ => {}
                    }
                }
                Ok(n)
            }
        }
        let data = [1; PAGE_BYTES + 2];
        let mode = Cell::new(0);
        let id = Identity {
            bytes: data.len() as u64,
            sha256: Sha256::digest(&data),
        };
        let mut page = [0; PAGE_BYTES];
        let mut index = [[0; 32]; 2];
        let mut out = [9; 4];
        let mut r = Reader::open(Input(&data, &mode), id, &mut index, &mut page).unwrap();
        for (setting, err) in [(1, Error::Integrity), (2, Error::Io)] {
            mode.set(setting);
            assert_eq!(r.read_exact(id.bytes - 4, &mut out), Err(err));
            assert_eq!(out, [0; 4]);
        }
        mode.set(0);
        r.read_exact(id.bytes - 4, &mut out).unwrap();
        assert_eq!(out, [1; 4]);
    }
}
