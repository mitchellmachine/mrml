#![no_std]
#![forbid(unsafe_code)]
//! Dormant consumer of public update metadata.
//! Transport requires an owner-issued stream and a reviewed TLS request entry point.

use mrml_kernel::{Capability, CapabilitySpace, ObjectId, Rights};
#[cfg(any(windows, target_os = "linux"))]
use mrml_package_format::MAX_SYSTEM_RELEASE_BYTES;

#[cfg(any(windows, target_os = "linux"))]
pub mod handoff;
#[cfg(any(windows, target_os = "linux"))]
pub mod hosted;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ReadError {
    Denied,
    Unavailable,
    InvalidFrame,
    TooLarge,
    TlsRejected,
}

pub struct TorMetadataService {
    endpoint: ObjectId,
}

impl TorMetadataService {
    pub fn new(endpoint: ObjectId) -> Self {
        Self { endpoint }
    }

    fn authorize_read<const N: usize>(
        &self,
        caps: &CapabilitySpace<N>,
        read: Capability,
    ) -> Result<(), ReadError> {
        if caps.authorize_exact(read, Rights::READ) == Ok(self.endpoint) {
            Ok(())
        } else {
            Err(ReadError::Denied)
        }
    }

    pub fn read_release<const N: usize>(
        &self,
        caps: &CapabilitySpace<N>,
        read: Capability,
        _output: &mut [u8],
    ) -> Result<usize, ReadError> {
        self.authorize_read(caps, read)?;
        Err(ReadError::Unavailable)
    }
}
