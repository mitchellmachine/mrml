//! Metadata from the successful, final ExitBootServices attempt. This does
//! not own the firmware buffer or grant page-table write access.

use crate::{Status, status_is_error};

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
}
