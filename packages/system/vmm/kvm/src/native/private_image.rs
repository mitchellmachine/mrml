//! Device-free preparation before a supervisor or vCPU is installed.
use super::*;
use mrml_kernel::{ArtifactKind, PreparedMicrovmGuestRam, VerifiedExecutable};

// Each VM has its own GPA namespace. No slot is shared between two VMs.
const IMAGE_GPA: u64 = PAGE_SIZE;

/// Borrows a private KVM image mapping during construction. The only
/// observation is a complete image comparison; no fd, address or mapping
/// escapes, and this object provides no vCPU entry.
pub struct PrivateKvmImage<'a> {
    memory: &'a KvmGuestMemory<1>,
    length: usize,
}

impl PrivateKvmImage<'_> {
    pub fn matches(&self, expected: &[u8]) -> Result<bool, KvmError> {
        if expected.len() != self.length {
            return Ok(false);
        }
        let mut page = [0; PAGE_SIZE as usize];
        for (index, chunk) in expected.chunks(page.len()).enumerate() {
            let buffer = &mut page[..chunk.len()];
            self.memory
                .read(IMAGE_GPA + index as u64 * PAGE_SIZE, buffer)?;
            if chunk != buffer {
                return Ok(false);
            }
        }
        Ok(true)
    }
}

impl KvmSystem {
    /// Charges exactly one verified image's private RAM phase. A fresh VM
    /// receives one guest-read-only slot. The VM is closed before releasing
    /// host backing on every return and unwind, including callback failure.
    pub fn with_private_image<R>(
        &self,
        image: &VerifiedExecutable<'_>,
        entry: u64,
        ram: &mut PreparedMicrovmGuestRam,
        inspect: impl FnOnce(&PrivateKvmImage<'_>) -> R,
    ) -> Result<R, KvmError> {
        let size = image.image().image_size() as usize;
        let base = entry
            .checked_sub(u64::from(image.image().entry_rva()))
            .ok_or(KvmError::InvalidMapping)?;
        let pages = (size as u64).div_ceil(PAGE_SIZE);
        if !matches!(
            image.artifact().kind(),
            ArtifactKind::ApplicationImage | ArtifactKind::ServiceImage
        ) || pages == 0
            || ram.remaining_pages() != pages
            || ram.total_pages() != pages
        {
            return Err(KvmError::InvalidMapping);
        }
        if Self::extension(&self.file, KVM_CAP_READONLY_MEM) < 1 {
            return Err(KvmError::UnsupportedCapability(KVM_CAP_READONLY_MEM));
        }
        ram.consume_phase(pages)
            .map_err(|_| KvmError::InvalidMapping)?;
        // Locals are destroyed in reverse declaration order. Even if register
        // or inspection fails, the last VM fd closes before its RAM is freed.
        let mut memory = KvmGuestMemory::<1>::new();
        let vm = self.create_vm()?;
        let extent = pages * PAGE_SIZE;
        // The private loader owns writable host storage. KVM receives only
        // the immutable slot below, after materialization from the verified PE.
        let (slot, host) = memory.allocate(IMAGE_GPA, extent as usize, false)?;
        memory.load_verified_executable(image, IMAGE_GPA, base)?;
        vm.register_memory(KvmMemoryRegion::new(slot, IMAGE_GPA, extent, host, true)?)?;
        Ok(inspect(&PrivateKvmImage {
            memory: &memory,
            length: size,
        }))
    }
}
