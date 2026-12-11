//! Borrow the selected Network lease for the fixed update-origin request.

use super::{
    MetadataOriginPolicy, MetadataResponse, TlsError, TlsRecordStream, UpdateObject, update_request,
};
use core::task::Poll;
use mrml_network_lease::{
    UpdateStreamLease,
    guest::{Error, GuestStream, InstalledLink, MAX_IO_BYTES},
};

#[cfg(feature = "installed_metadata_fixture")]
#[path = "guest_metadata_fixture.rs"]
pub(super) mod fixture;

impl MetadataOriginPolicy<'_> {
    /// The caller retains the exact lease for retirement, including when the
    /// handshake or request fails. The predicate gates each bounded IPC step.
    pub fn request_installed<'s, L: InstalledLink, B>(
        &self,
        lease: &'s mut UpdateStreamLease<GuestStream<L>, B>,
        may_transfer: &'s dyn Fn() -> bool,
    ) -> Result<MetadataResponse<impl TlsRecordStream + 's>, TlsError> {
        if !may_transfer() {
            return Err(TlsError::Io);
        }
        update_request(
            InstalledStream {
                lease,
                may_transfer,
            },
            self.roots,
            self.trusted_seconds,
            UpdateObject::Metadata,
        )
    }
}

struct InstalledStream<'s, L: InstalledLink, B> {
    lease: &'s mut UpdateStreamLease<GuestStream<L>, B>,
    may_transfer: &'s dyn Fn() -> bool,
}

impl<L: InstalledLink, B> TlsRecordStream for InstalledStream<'_, L, B> {
    fn read_exact(&mut self, mut output: &mut [u8]) -> Result<(), TlsError> {
        while !output.is_empty() {
            let limit = output.len().min(MAX_IO_BYTES);
            let n = transfer(self.may_transfer, || {
                self.lease
                    .with_guest_stream(|stream| stream.poll_read(&mut output[..limit]))
            })?;
            output = &mut output[n..];
        }
        Ok(())
    }

    fn write_all(&mut self, mut input: &[u8]) -> Result<(), TlsError> {
        while !input.is_empty() {
            let limit = input.len().min(MAX_IO_BYTES);
            let n = transfer(self.may_transfer, || {
                self.lease
                    .with_guest_stream(|stream| stream.poll_write(&input[..limit]))
            })?;
            input = &input[n..];
        }
        Ok(())
    }
}

fn transfer(
    may_transfer: &dyn Fn() -> bool,
    mut step: impl FnMut() -> Result<Poll<usize>, Error>,
) -> Result<usize, TlsError> {
    // A local step bound also limits a faulty peer that repeatedly returns
    // Pending. The request and provider deadlines are independently enforced.
    for _ in 0..1_048_576 {
        if !may_transfer() {
            return Err(TlsError::Io);
        }
        match step().map_err(|_| TlsError::Io)? {
            Poll::Ready(n) if n != 0 && may_transfer() => return Ok(n),
            Poll::Ready(_) => return Err(TlsError::Io),
            Poll::Pending => mrml_runtime::yield_now(),
        }
    }
    Err(TlsError::Io)
}
