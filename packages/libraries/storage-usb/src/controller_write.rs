//! Controller-local attenuation of an already owned, writable BOT disk.
use super::{
    BulkTransport, Error, NonZeroU64, OpaqueHandle, SECTOR_BYTES, UsbDisk, UsbReadProvider,
};
use core::ops::Range;

/// The controller registers its probed disk once, using its own session allocator
/// and medium generation. The transport pins the connection and rejects changes
/// at transfer time. This owner is never reconstructed from guest request bytes.
pub struct ControllerWriteMedium<T: BulkTransport> {
    pub(super) provider: UsbReadProvider<T>,
}

impl<T: BulkTransport> ControllerWriteMedium<T> {
    pub fn new(disk: UsbDisk<T>, session: OpaqueHandle, generation: NonZeroU64) -> Self {
        Self {
            provider: UsbReadProvider::registered(disk, session, generation),
        }
    }

    /// Lend an already authorized data extent to one operation. The controller
    /// owner must obtain the sector and range from its exclusive allocation.
    /// This is a local narrowing of its raw disk, not a guest grant issuer.
    pub fn sector_writer(
        &mut self,
        session: OpaqueHandle,
        generation: NonZeroU64,
        sector: u64,
        bytes: Range<usize>,
    ) -> Option<SectorWriter<'_, T>> {
        if !self.provider.session_is_live(session, generation.get())
            || self.provider.disk.lba(sector).is_err()
            || bytes.is_empty()
            || bytes.end > SECTOR_BYTES
        {
            return None;
        }
        Some(SectorWriter {
            medium: self,
            sector,
            bytes,
        })
    }

    /// Permanently withdraw the local writer before releasing the controller.
    pub fn retire(&mut self) {
        self.provider.invalidate_session();
        self.provider.disk.faulted = true;
    }

    /// Return the controller's original read provider for read requests or teardown.
    pub fn into_read_provider(mut self) -> UsbReadProvider<T> {
        if self.provider.disk.faulted {
            self.provider.invalidate_session();
        }
        self.provider
    }
}

pub struct SectorWriter<'a, T: BulkTransport> {
    medium: &'a mut ControllerWriteMedium<T>,
    sector: u64,
    bytes: Range<usize>,
}

#[derive(Debug, Eq, PartialEq)]
pub enum SectorWriteError<E> {
    Length,
    Changed,
    Device(Error<E>),
}

impl<'a, T: BulkTransport> SectorWriter<'a, T> {
    /// Check the original file bytes and preserve every byte outside this
    /// range. Only the transport held at registration can execute the commands.
    pub fn replace(
        self,
        expected: &[u8],
        replacement: &[u8],
    ) -> Result<SectorWriteCompletion<'a, T>, SectorWriteError<T::Error>> {
        self.replace_while(expected, replacement, &|| true)
    }

    pub(super) fn replace_while(
        self,
        expected: &[u8],
        replacement: &[u8],
        live: &impl Fn() -> bool,
    ) -> Result<SectorWriteCompletion<'a, T>, SectorWriteError<T::Error>> {
        if expected.len() != self.bytes.len() || replacement.len() != self.bytes.len() {
            return Err(SectorWriteError::Length);
        }
        let disk = &mut self.medium.provider.disk;
        let mut image = [0; SECTOR_BYTES];
        disk.read_sector_while(self.sector, &mut image, live)
            .map_err(SectorWriteError::Device)?;
        if &image[self.bytes.clone()] != expected {
            return Err(SectorWriteError::Changed);
        }
        image[self.bytes.clone()].copy_from_slice(replacement);
        let tags = disk
            .write_sector_completion_while(self.sector, &image, live)
            .map_err(SectorWriteError::Device)?;
        Ok(SectorWriteCompletion {
            medium: self.medium,
            sector: self.sector,
            bytes: self.bytes,
            tags,
        })
    }
}

/// Historical completion of one exact update. The borrow retains the original
/// owner. The tags identify successful CSWs on that transport only and confer
/// no authority to open a file, write, flush, or attest to live placement.
pub struct SectorWriteCompletion<'a, T: BulkTransport> {
    medium: &'a ControllerWriteMedium<T>,
    sector: u64,
    bytes: Range<usize>,
    tags: [u32; 3],
}

impl<T: BulkTransport> SectorWriteCompletion<'_, T> {
    pub fn session(&self) -> OpaqueHandle {
        self.medium.provider.device.session
    }
    pub fn media_generation(&self) -> u64 {
        self.medium.provider.device.media_generation
    }
    pub fn sector(&self) -> u64 {
        self.sector
    }
    pub fn bytes(&self) -> Range<usize> {
        self.bytes.clone()
    }
    /// WRITE(10), non-IMMED SYNCHRONIZE CACHE(10), and independently verified READ(10).
    pub fn command_tags(&self) -> [u32; 3] {
        self.tags
    }
}
