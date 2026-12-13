//! ABI-neutral address description for an application entry.

use core::ops::Range;

/// The image extent, entry address, stack window and initial stack use.
/// Format-specific validation and mapping authority belong to the caller.
#[derive(Debug, Eq, PartialEq)]
pub struct ApplicationLaunchLayout {
    pub image: Range<u64>,
    pub entry: u64,
    pub stack: Range<u64>,
    pub entry_stack: Range<u64>,
}

impl ApplicationLaunchLayout {
    pub fn image_overlaps_stack(&self) -> bool {
        self.image.start < self.stack.end && self.stack.start < self.image.end
    }
}
