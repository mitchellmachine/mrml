//! Populate an unpublished reservation. Only the allocator can implement the
//! transaction for its own guest RAM and stopped vCPU.
use super::super::{PAYLOADS, verify_reader};
use super::{CMDLINE, COMMAND, PARAMS, RAM_END, layout};
use crate::abi::AbiOpaqueHandle;

pub struct LinuxBootImage<'a> {
    plan: super::Plan,
    protected: &'a [u8],
    initrd: &'a [u8],
}

#[derive(Debug, PartialEq, Eq)]
pub struct Entry {
    pub rip: u64,
    pub rsi: u64,
}

/// A linear guard for a single stopped vCPU and exactly `ram_bytes` fresh,
/// private, zeroed RAM bytes. The owner pins both under one reservation.
/// Every write and seal must reject revocation under the owner's lock.
/// Drop before a successful seal discards all staged bytes, unloading and
/// scrubbing private backing before reuse. Seal leaves the vCPU stopped.
pub trait Reservation: Sized {
    // Selection is scoped to the issuing owner. The handle alone grants no rights.
    type Prepared;
    fn identity(&self) -> AbiOpaqueHandle;
    fn ram_bytes(&self) -> u64;
    fn write(&mut self, gpa: u64, bytes: &[u8]) -> Result<(), String>;
    fn seal(self, entry: Entry) -> Result<Self::Prepared, String>;
}

impl<'a> LinuxBootImage<'a> {
    /// Authenticate the same immutable buffers used for all subsequent writes.
    pub fn verified(kernel: &'a [u8], initrd: &'a [u8]) -> Result<Self, String> {
        for (data, (_, _, size, hash)) in [kernel, initrd].into_iter().zip(PAYLOADS) {
            if data.len() as u64 != size {
                return Err("unexpected boot payload length".into());
            }
            verify_reader(data, size, hash)?;
        }
        Self::from_layout(kernel, initrd)
    }

    fn from_layout(kernel: &'a [u8], initrd: &'a [u8]) -> Result<Self, String> {
        let header = kernel.get(..1024).ok_or("short kernel header")?;
        let plan = layout(
            header.try_into().unwrap(),
            kernel.len() as u64,
            initrd.len() as u64,
            RAM_END,
        )?;
        let protected = &kernel[plan.source as usize..(plan.source + plan.source_bytes) as usize];
        Ok(Self {
            plan,
            protected,
            initrd,
        })
    }

    pub fn materialize<R: Reservation>(
        &self,
        selected: AbiOpaqueHandle,
        mut lease: R,
    ) -> Result<R::Prepared, String> {
        if lease.identity() != selected || lease.ram_bytes() != RAM_END {
            return Err("guest generation or reserved RAM mismatch".into());
        }
        for (base, data) in [
            (self.plan.kernel, self.protected),
            (self.plan.initrd, self.initrd),
            (COMMAND, CMDLINE),
            (PARAMS, self.plan.params.as_slice()),
        ] {
            let mut gpa = base;
            for chunk in data.chunks(64 * 1024) {
                lease.write(gpa, chunk)?;
                gpa += chunk.len() as u64;
            }
        }
        lease.seal(Entry {
            rip: self.plan.kernel + 0x200,
            rsi: PARAMS,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;

    #[derive(Default)]
    struct Backing {
        pages: BTreeMap<u64, Vec<u8>>,
        operations: usize,
        cleaned: bool,
    }
    struct Lease<'a> {
        backing: &'a mut Backing,
        fail_at: usize,
        sealed: bool,
    }
    impl Lease<'_> {
        fn check(&mut self) -> Result<(), String> {
            self.backing.operations += 1;
            if self.backing.operations == self.fail_at {
                Err("revoked".into())
            } else {
                Ok(())
            }
        }
    }
    impl Drop for Lease<'_> {
        fn drop(&mut self) {
            if !self.sealed {
                self.backing.pages.clear();
                self.backing.cleaned = true;
            }
        }
    }
    impl Reservation for Lease<'_> {
        type Prepared = Entry;
        fn identity(&self) -> AbiOpaqueHandle {
            AbiOpaqueHandle::new(7, 2).unwrap()
        }
        fn ram_bytes(&self) -> u64 {
            RAM_END
        }
        fn write(&mut self, gpa: u64, bytes: &[u8]) -> Result<(), String> {
            self.check()?;
            self.backing.pages.insert(gpa, bytes.to_vec());
            Ok(())
        }
        fn seal(mut self, entry: Entry) -> Result<Entry, String> {
            self.check()?;
            self.sealed = true;
            Ok(entry)
        }
    }
    #[test]
    fn exact_layout_and_generation_scoped_rollback() {
        let mut kernel = vec![0x5a; 6656];
        kernel[..1024].copy_from_slice(&super::super::tests::header());
        let initrd = vec![0x61; 65537];
        assert!(LinuxBootImage::verified(&kernel, &initrd).is_err());
        let image = LinuxBootImage::from_layout(&kernel, &initrd).unwrap();
        for (selected, fail_at) in [((8, 2), 0), ((7, 1), 0), ((7, 2), 2), ((7, 2), 6)] {
            let mut backing = Backing::default();
            let lease = Lease {
                backing: &mut backing,
                fail_at,
                sealed: false,
            };
            assert!(
                image
                    .materialize(AbiOpaqueHandle::new(selected.0, selected.1).unwrap(), lease)
                    .is_err()
            );
            assert_eq!(backing.operations, fail_at);
            assert!(backing.cleaned && backing.pages.is_empty());
        }
        let mut backing = Backing::default();
        let entry = image
            .materialize(
                AbiOpaqueHandle::new(7, 2).unwrap(),
                Lease {
                    backing: &mut backing,
                    fail_at: 0,
                    sealed: false,
                },
            )
            .unwrap();
        assert_eq!(
            entry,
            Entry {
                rip: image.plan.kernel + 512,
                rsi: PARAMS
            }
        );
        assert_eq!(backing.pages[&image.plan.kernel], kernel[2560..]);
        assert_eq!(backing.pages[&image.plan.initrd], initrd[..65536]);
        assert_eq!(backing.pages[&(image.plan.initrd + 65536)], initrd[65536..]);
        assert_eq!(backing.pages[&PARAMS], image.plan.params);
        assert_eq!(backing.pages[&COMMAND], CMDLINE);
        assert_eq!(backing.pages.len(), 5);
    }
}
