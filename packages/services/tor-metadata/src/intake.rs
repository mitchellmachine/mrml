use mrml_kernel::{Capability, CapabilitySpace, ObjectId, Rights};
use mrml_package_format::MAX_SYSTEM_RELEASE_BYTES;

#[path = "hosted.rs"]
pub(crate) mod response;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ReadError {
    Denied,
    Unavailable,
    InvalidFrame,
    TooLarge,
    TlsRejected,
}

pub struct TorMetadataService {
    pub(super) endpoint: ObjectId,
}

impl TorMetadataService {
    pub fn new(endpoint: ObjectId) -> Self {
        Self { endpoint }
    }

    pub(super) fn authorize_read<const N: usize>(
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

    /// Check framed metadata already supplied by the caller. A successful
    /// parse supplies untrusted bytes to a subsequent release verifier.
    pub fn parse_release_response<'a, const N: usize>(
        &self,
        caps: &CapabilitySpace<N>,
        read: Capability,
        frame: &'a [u8],
    ) -> Result<&'a [u8], ReadError> {
        self.authorize_read(caps, read)?;
        response::response_body(frame)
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
