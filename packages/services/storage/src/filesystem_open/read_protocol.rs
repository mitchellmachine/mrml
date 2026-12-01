//! Storage-owner side of the generation-three filesystem READ call.
//! The supervisor supplies the authenticated application endpoint separately.
use super::{ApplicationFileRead, ApplicationFileReadError, MAX_APPLICATION_FILE_READ};
use crate::{FileReadBackend, FileReadError};
use core::sync::atomic::{AtomicU32, Ordering};
use mrml_interface_storage_filesystem_v3::{
    OpaqueHandle, ProtocolError, READ_REQUEST_BYTES, READ_RESPONSE_BYTES, ReadError,
    decode_read_request, encode_read_response,
};
use mrml_kernel::{ApplicationMicrovmEndpoint, ApplicationMicrovmFactory};

// Each owner-local binding receives fresh wire names. They cannot select a
// different file or be used as the owner's delegable storage handle.
static NEXT_BINDING: AtomicU32 = AtomicU32::new(1);

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ApplicationReadNames {
    pub volume: OpaqueHandle,
    pub mount_generation: u64,
    pub file: OpaqueHandle,
}

pub struct ApplicationFileProtocol<
    'a,
    F: ApplicationMicrovmFactory,
    B,
    const D: usize,
    const A: usize,
    const E: usize,
> {
    file: ApplicationFileRead<'a, F, B, D, A, E>,
    names: ApplicationReadNames,
}

struct PrivateReply<'a>(&'a mut [u8]);

impl Drop for PrivateReply<'_> {
    fn drop(&mut self) {
        self.0.fill(0);
    }
}

impl<
    'a,
    F: ApplicationMicrovmFactory,
    B: FileReadBackend,
    const D: usize,
    const A: usize,
    const E: usize,
> ApplicationFileProtocol<'a, F, B, D, A, E>
{
    pub fn bind(file: ApplicationFileRead<'a, F, B, D, A, E>) -> Option<Self> {
        let generation = NEXT_BINDING
            .try_update(Ordering::Relaxed, Ordering::Relaxed, |n| n.checked_add(1))
            .ok()?;
        let names = ApplicationReadNames {
            volume: OpaqueHandle::new(0, generation)?,
            mount_generation: file.mount_generation,
            file: OpaqueHandle::new(1, generation)?,
        };
        Some(Self { file, names })
    }

    pub const fn names(&self) -> ApplicationReadNames {
        self.names
    }

    /// Consumers with a resident page must recheck this before serving it.
    pub fn checked_len(
        &self,
        source: ApplicationMicrovmEndpoint,
    ) -> Result<u64, ApplicationFileReadError<B::Error>> {
        self.file.checked_len(source)
    }

    /// Execute one canonical READ into bounded, owner-private staging. The
    /// callback receives only the selected bytes on success and none on error.
    /// A reply cannot borrow staging past the callback. No view maps memory.
    pub fn read<R>(
        &mut self,
        source: ApplicationMicrovmEndpoint,
        wire: &[u8; READ_REQUEST_BYTES],
        staging: &mut [u8],
        mut consume: impl FnMut([u8; READ_RESPONSE_BYTES], &[u8]) -> R,
    ) -> Result<R, ProtocolError> {
        if staging.len() > MAX_APPLICATION_FILE_READ {
            return Err(ProtocolError::InvalidRequest);
        }
        let private = PrivateReply(staging);
        let request = decode_read_request(wire, private.0.len() as u64)?;
        let start = request.output.offset() as usize;
        let len = request.output.length() as usize;
        let out = &mut private.0[start..start + len];
        if request.volume != self.names.volume
            || request.generation != self.names.mount_generation
            || request.file != self.names.file
        {
            return Ok(consume(
                encode_read_response(Err(ReadError::StaleObject)),
                &[],
            ));
        }
        let result = self
            .file
            .with_staged_extent(source, request.offset, out, |bytes| {
                consume(encode_read_response(Ok(len as u64)), bytes)
            });
        Ok(match result {
            Ok(reply) => reply,
            Err(error) => {
                let status = match error {
                    ApplicationFileReadError::Denied
                    | ApplicationFileReadError::File(
                        FileReadError::Authority(_) | FileReadError::WrongFile,
                    ) => ReadError::PermissionDenied,
                    ApplicationFileReadError::TooLarge
                    | ApplicationFileReadError::File(
                        FileReadError::OutOfRange
                        | FileReadError::TooLarge
                        | FileReadError::Arithmetic,
                    ) => ReadError::InvalidRequest,
                    _ => ReadError::IoFailure,
                };
                consume(encode_read_response(Err(status)), &[])
            }
        })
    }
}
