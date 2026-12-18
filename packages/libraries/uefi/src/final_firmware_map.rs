//! Metadata from the successful, final ExitBootServices attempt. This does
//! not own the firmware buffer or grant page-table write access.

use crate::{
    MAX_NORMALIZED_REGIONS, NormalizeError, NormalizedRegion, Status, normalize_memory_map,
    status_is_error,
};

pub(super) struct FinalFirmwareMap {
    pub(super) size: usize,
    pub(super) descriptor_size: usize,
}

impl FinalFirmwareMap {
    /// Called only with the status of the attempt that used the map in the
    /// firmware buffer. A rejected map key cannot produce a final receipt.
    pub(super) fn from_exit_attempt(
        status: Status,
        size: usize,
        descriptor_size: usize,
    ) -> Result<Self, Status> {
        if status_is_error(status) {
            return Err(status);
        }
        Ok(Self {
            size,
            descriptor_size,
        })
    }

    /// Normalize the bytes from this final attempt into the caller's region
    /// buffer, retaining both borrows as one private view. No slice supplied
    /// later can stand in for the source of these regions.
    pub(super) fn normalize_into<'a, 'b>(
        self,
        raw: &'a [u8],
        framebuffer_base: u64,
        framebuffer_bytes: u64,
        output: &'b mut [NormalizedRegion; MAX_NORMALIZED_REGIONS],
    ) -> Result<NormalizedFinalMap<'a, 'b>, NormalizeError> {
        if raw.len() != self.size {
            return Err(NormalizeError::Truncated);
        }
        let count = normalize_memory_map(
            raw,
            self.descriptor_size,
            framebuffer_base,
            framebuffer_bytes,
            output,
        )?;
        if count == 0 {
            return Err(NormalizeError::Empty);
        }
        Ok(NormalizedFinalMap {
            raw,
            descriptor_size: self.descriptor_size,
            output,
            count,
        })
    }
}

/// Raw final-exit bytes and regions derived from those same bytes. The
/// existing DMA and host-table tags may refine the owned output in place.
pub(super) struct NormalizedFinalMap<'a, 'b> {
    raw: &'a [u8],
    descriptor_size: usize,
    output: &'b mut [NormalizedRegion; MAX_NORMALIZED_REGIONS],
    count: usize,
}

impl<'a, 'b> NormalizedFinalMap<'a, 'b> {
    #[cfg(any(feature = "retained-envelope-boot", test))]
    pub(super) fn raw(&self) -> &[u8] {
        self.raw
    }
    #[cfg(any(feature = "retained-envelope-boot", test))]
    pub(super) fn descriptor_size(&self) -> usize {
        self.descriptor_size
    }
    #[cfg(any(feature = "retained-envelope-boot", test))]
    pub(super) fn regions(&self) -> &[NormalizedRegion] {
        &self.output[..self.count]
    }
    pub(super) fn output(&mut self) -> &mut [NormalizedRegion; MAX_NORMALIZED_REGIONS] {
        self.output
    }
    pub(super) fn count(&self) -> usize {
        self.count
    }
    pub(super) fn update_count(&mut self, count: usize) -> Result<(), NormalizeError> {
        if count == 0 || count > MAX_NORMALIZED_REGIONS {
            return Err(NormalizeError::Truncated);
        }
        self.count = count;
        Ok(())
    }
    pub(super) fn into_parts(
        self,
    ) -> (
        &'a [u8],
        usize,
        &'b mut [NormalizedRegion; MAX_NORMALIZED_REGIONS],
        usize,
    ) {
        (self.raw, self.descriptor_size, self.output, self.count)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{NormalizedMemoryKind, SUCCESS};

    #[test]
    fn final_view_keeps_the_normalized_output_with_its_original_bytes() {
        let mut raw = [0u8; 80];
        raw[..4].copy_from_slice(&2u32.to_le_bytes());
        raw[8..16].copy_from_slice(&0x20_000u64.to_le_bytes());
        raw[24..32].copy_from_slice(&5u64.to_le_bytes());
        raw[40..44].copy_from_slice(&11u32.to_le_bytes());
        raw[48..56].copy_from_slice(&0xa0000u64.to_le_bytes());
        raw[64..72].copy_from_slice(&1u64.to_le_bytes());
        let mut output = [NormalizedRegion::EMPTY; MAX_NORMALIZED_REGIONS];
        let receipt = FinalFirmwareMap::from_exit_attempt(SUCCESS, raw.len(), 40).unwrap();
        let mut bound = receipt
            .normalize_into(&raw, 0xa0000, 4096, &mut output)
            .unwrap();
        let count = bound.count();
        assert_eq!(bound.output()[0].kind, NormalizedMemoryKind::Reserved);
        bound.update_count(count).unwrap();
        let (bytes, stride, regions, kept_count) = bound.into_parts();
        assert_eq!(bytes, raw);
        assert_eq!(stride, 40);
        assert_eq!(kept_count, count);
        assert_eq!(regions[0].start, 0x20_000);
    }
}
