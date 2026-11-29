//! Synchronous suballocations in an already charged, private service arena.
//! Only the trusted service calls this adapter after resolving grants. These
//! local handles cannot be decoded from a client frame or leave their scope.
use crate::MAX_BYTES;
use core::{marker::PhantomData, ops::Range};
use mrml_kernel::{BufferAccess, BufferId, BufferMode, GpuError, VirtualGpuSession};

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct Usage {
    pub upload: bool,
    pub readback: bool,
    pub transfer_source: bool,
    pub transfer_destination: bool,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TransferError {
    InvalidExtent,
    UsageDenied,
    Overlap,
    Resource(GpuError),
}

type Scope<'id> = PhantomData<fn(&'id ()) -> &'id ()>;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct LocalBuffer<'id> {
    id: BufferId,
    scope: Scope<'id>,
}

pub struct TransferPool<'id, 'mem, const S: usize, const B: usize> {
    arena: &'mem mut [[u8; B]; S],
    accounting: VirtualGpuSession<S>,
    usages: [Usage; S],
    scope: Scope<'id>,
}

/// The higher-ranked borrow gives each invocation a distinct local buffer
/// type, even for nested pools with identical slot and generation numbers.
/// The backing stays borrowed until all suballocations have been retired.
pub fn with_transfer_pool<const S: usize, const B: usize, R>(
    arena: &mut [[u8; B]; S],
    budget: usize,
    run: impl for<'id> FnOnce(&mut TransferPool<'id, '_, S, B>) -> R,
) -> Result<R, TransferError> {
    let capacity = S.checked_mul(B).ok_or(TransferError::InvalidExtent)?;
    if S > 64 || budget == 0 || budget > capacity || capacity > MAX_BYTES {
        return Err(TransferError::InvalidExtent);
    }
    Ok(run(&mut TransferPool {
        arena,
        accounting: VirtualGpuSession::new(budget as u64),
        usages: [Usage::default(); S],
        scope: PhantomData,
    }))
}

impl<const S: usize, const B: usize> Drop for TransferPool<'_, '_, S, B> {
    fn drop(&mut self) {
        for slot in self.arena.iter_mut() {
            slot.fill(0);
        }
    }
}

#[derive(Clone, Copy)]
enum Access {
    Upload,
    Readback,
    Source,
    Destination,
}

impl<'id, const S: usize, const B: usize> TransferPool<'id, '_, S, B> {
    pub fn allocate(
        &mut self,
        bytes: usize,
        usage: Usage,
    ) -> Result<LocalBuffer<'id>, TransferError> {
        if bytes == 0 || bytes > B {
            return Err(TransferError::InvalidExtent);
        }
        if usage == Usage::default() {
            return Err(TransferError::UsageDenied);
        }
        let id = self
            .accounting
            .allocate(bytes as u64)
            .map_err(TransferError::Resource)?;
        let slot = id.slot() as usize;
        self.arena[slot][..bytes].fill(0);
        self.usages[slot] = usage;
        Ok(LocalBuffer {
            id,
            scope: PhantomData,
        })
    }

    pub fn allocated_bytes(&self) -> u64 {
        self.accounting.allocated_bytes()
    }

    pub fn retire(&mut self, buffer: LocalBuffer<'id>) -> Result<(), TransferError> {
        let bytes = self
            .accounting
            .free(buffer.id)
            .map_err(TransferError::Resource)?;
        let slot = buffer.id.slot() as usize;
        self.arena[slot][..bytes as usize].fill(0);
        self.usages[slot] = Usage::default();
        Ok(())
    }

    fn range(
        &self,
        buffer: LocalBuffer<'id>,
        offset: u64,
        length: u64,
        access: Access,
    ) -> Result<Range<usize>, TransferError> {
        let mode = match access {
            Access::Readback | Access::Source => BufferMode::Read,
            Access::Upload | Access::Destination => BufferMode::Write,
        };
        self.accounting
            .validate_access(BufferAccess::new(buffer.id, offset, length, mode))
            .map_err(TransferError::Resource)?;
        let usage = self.usages[buffer.id.slot() as usize];
        let permitted = match access {
            Access::Upload => usage.upload,
            Access::Readback => usage.readback,
            Access::Source => usage.transfer_source,
            Access::Destination => usage.transfer_destination,
        };
        if !permitted {
            return Err(TransferError::UsageDenied);
        }
        Ok(offset as usize..(offset + length) as usize)
    }

    pub fn upload(
        &mut self,
        buffer: LocalBuffer<'id>,
        offset: u64,
        bytes: &[u8],
    ) -> Result<(), TransferError> {
        let range = self.range(buffer, offset, bytes.len() as u64, Access::Upload)?;
        self.arena[buffer.id.slot() as usize][range].copy_from_slice(bytes);
        Ok(())
    }

    pub fn readback(
        &self,
        buffer: LocalBuffer<'id>,
        offset: u64,
        bytes: &mut [u8],
    ) -> Result<(), TransferError> {
        let range = self.range(buffer, offset, bytes.len() as u64, Access::Readback)?;
        bytes.copy_from_slice(&self.arena[buffer.id.slot() as usize][range]);
        Ok(())
    }

    pub fn fill(
        &mut self,
        buffer: LocalBuffer<'id>,
        offset: u64,
        length: u64,
        value: u8,
    ) -> Result<(), TransferError> {
        let range = self.range(buffer, offset, length, Access::Destination)?;
        self.arena[buffer.id.slot() as usize][range].fill(value);
        Ok(())
    }

    pub fn copy(
        &mut self,
        source: LocalBuffer<'id>,
        from: u64,
        dest: LocalBuffer<'id>,
        to: u64,
        bytes: u64,
    ) -> Result<(), TransferError> {
        let read = self.range(source, from, bytes, Access::Source)?;
        let write = self.range(dest, to, bytes, Access::Destination)?;
        let src = source.id.slot() as usize;
        let dst = dest.id.slot() as usize;
        if src == dst {
            if read.start < write.end && write.start < read.end {
                return Err(TransferError::Overlap);
            }
            self.arena[dst].copy_within(read, write.start);
        } else {
            let [input, output] = self
                .arena
                .get_disjoint_mut([src, dst])
                .map_err(|_| TransferError::InvalidExtent)?;
            output[write].copy_from_slice(&input[read]);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    const SRC: Usage = Usage {
        upload: true,
        readback: false,
        transfer_source: true,
        transfer_destination: false,
    };
    const DST: Usage = Usage {
        upload: false,
        readback: true,
        transfer_source: false,
        transfer_destination: true,
    };

    #[test]
    fn private_charge_usage_and_stale_reuse_are_independent() {
        let mut arena = [[0xcc; 8]; 3];
        with_transfer_pool(&mut arena, 16, |pool| {
            let a = pool.allocate(8, SRC).unwrap();
            let b = pool.allocate(8, DST).unwrap();
            assert_eq!(pool.allocated_bytes(), 16);
            assert_eq!(
                pool.allocate(1, SRC),
                Err(TransferError::Resource(GpuError::QuotaExceeded))
            );
            pool.upload(a, 0, &[10, 11, 12, 13, 14, 15, 16, 17])
                .unwrap();
            pool.fill(b, 0, 8, 238).unwrap();
            pool.copy(a, 2, b, 1, 4).unwrap();
            let mut out = [1; 8];
            assert_eq!(
                pool.readback(a, 0, &mut out),
                Err(TransferError::UsageDenied)
            );
            assert_eq!(out, [1; 8]);
            assert_eq!(pool.upload(b, 0, &out), Err(TransferError::UsageDenied));
            assert!(pool.copy(a, 0, b, u64::MAX, 2).is_err());
            pool.readback(b, 0, &mut out).unwrap();
            assert_eq!(out, [238, 12, 13, 14, 15, 238, 238, 238]);
            pool.retire(a).unwrap();
            assert_eq!(pool.allocated_bytes(), 8);
            let fresh = pool.allocate(8, DST).unwrap();
            assert!(pool.copy(a, 0, b, 0, 1).is_err());
            assert!(pool.retire(a).is_err());
            pool.readback(fresh, 0, &mut out).unwrap();
            assert_eq!(out, [0; 8]);
            pool.readback(b, 0, &mut out).unwrap();
            assert_eq!(out, [238, 12, 13, 14, 15, 238, 238, 238]);
        })
        .unwrap();
        assert_eq!(arena, [[0; 8]; 3]);
    }

    #[test]
    fn same_backing_copy_validates_both_ranges_before_effects() {
        let mut arena = [[0xcc; 8]; 1];
        assert!(with_transfer_pool(&mut arena, 9, |_| ()).is_err());
        with_transfer_pool(&mut arena, 8, |pool| {
            assert!(pool.allocate(9, SRC).is_err());
            assert!(pool.allocate(1, Usage::default()).is_err());
            assert_eq!(pool.allocated_bytes(), 0);
            let a = pool
                .allocate(
                    8,
                    Usage {
                        upload: true,
                        readback: true,
                        transfer_source: true,
                        transfer_destination: true,
                    },
                )
                .unwrap();
            pool.upload(a, 0, &[0, 1, 2, 3, 4, 5, 6, 7]).unwrap();
            assert_eq!(pool.copy(a, 1, a, 2, 3), Err(TransferError::Overlap));
            assert!(pool.copy(a, 0, a, 7, 2).is_err());
            assert!(pool.fill(a, 0, 0, 8).is_err());
            let mut out = [0; 8];
            pool.readback(a, 0, &mut out).unwrap();
            assert_eq!(out, [0, 1, 2, 3, 4, 5, 6, 7]);
            pool.copy(a, 0, a, 4, 4).unwrap();
            pool.readback(a, 0, &mut out).unwrap();
            assert_eq!(out, [0, 1, 2, 3, 0, 1, 2, 3]);
            pool.retire(a).unwrap();
            assert_eq!(pool.allocated_bytes(), 0);
        })
        .unwrap();
    }
}
