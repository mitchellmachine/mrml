//! One updater stream under custody of the Network provider.
//!
//! The launcher adapter must bind an authenticated updater incarnation and lend
//! Network an already selected isolated duplex stream. It must keep the admission
//! in the control plane, authenticate each IPC peer before resolving a lease,
//! and drive the provider's timer and drain even if the updater disappears.

use core::num::NonZeroU64;
use core::ptr;
use core::task::Poll;

pub use mrml_network_lease::guest::MAX_IO_BYTES;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Incarnation {
    pub object: NonZeroU64,
    pub generation: NonZeroU64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Purpose {
    ReleaseMetadata,
    ArtifactPayload,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Request {
    pub provider_generation: NonZeroU64,
    pub purpose: Purpose,
    pub circuit: NonZeroU64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Selection<T> {
    pub updater: Incarnation,
    pub circuit: NonZeroU64,
    pub deadline: T,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    MissingAdmission,
    WrongOwner,
    WrongUpdater,
    WrongPurpose,
    WrongCircuit,
    StaleGeneration,
    Replay,
    Expired,
    Revoked,
    InvalidLength,
    Transport,
    NotRevoked,
}

#[derive(Debug)]
pub struct TransportError;

/// Network's trusted adapter for the one selected circuit. Each poll is bounded
/// and must obey the original monotonic deadline. The adapter must not retain
/// caller buffers, open another stream, or dial a different circuit. A pending
/// write accepts no bytes. A pending read delivers no bytes to the caller.
pub trait IsolatedDuplex<T> {
    fn circuit(&self) -> NonZeroU64;

    fn poll_read(&mut self, deadline: T, output: &mut [u8]) -> Result<Poll<usize>, TransportError>;

    fn poll_write(&mut self, deadline: T, input: &[u8]) -> Result<Poll<usize>, TransportError>;

    /// Stop new work for this stream. Any outstanding work stays in custody.
    fn fence(&mut self);

    /// Ready means both directions and their outstanding buffers are retired.
    /// A lost acknowledgment leaves this pending. Dropping the adapter before
    /// acknowledgment must quarantine any outstanding resources.
    fn poll_drain(&mut self) -> Poll<()>;
}

/// One exclusively borrowed identity per provider. Equal generation values
/// cannot make two owners interchangeable.
pub struct OwnerKey {
    generation: NonZeroU64,
}

impl OwnerKey {
    pub fn new(generation: NonZeroU64) -> Self {
        Self { generation }
    }
}

/// Retained by the trusted admission adapter. This is never an IPC payload.
pub struct Admission<'a>(&'a OwnerKey);

/// Affine handle for one duplex stream. It cannot access the transport without
/// the original owner, and its fields carry no independently usable authority.
pub struct Lease<'a, T> {
    owner: &'a OwnerKey,
    selection: Selection<T>,
}

impl<T: Copy> Lease<'_, T> {
    pub fn selection(&self) -> Selection<T> {
        self.selection
    }

    pub fn provider_generation(&self) -> NonZeroU64 {
        self.owner.generation
    }
}

#[derive(PartialEq)]
enum State {
    Available,
    Issued,
    Revoking,
    Drained,
}

/// One owned stream and one issuance for the lifetime of this provider. A retry
/// requires a freshly selected isolated stream and a new admission.
pub struct Provider<'a, T, D: IsolatedDuplex<T>, C> {
    owner: &'a OwnerKey,
    selection: Selection<T>,
    transport: D,
    now: C,
    state: State,
}

impl<'a, T: Copy + Ord, D: IsolatedDuplex<T>, C: Fn() -> T> Provider<'a, T, D, C> {
    /// Control-plane entry point. The caller supplies the already authenticated
    /// selection, its exclusive transport, and a trusted monotonic clock.
    pub fn bind(
        owner: &'a mut OwnerKey,
        updater: Incarnation,
        deadline: T,
        transport: D,
        now: C,
    ) -> (Self, Admission<'a>) {
        let selection = Selection {
            updater,
            circuit: transport.circuit(),
            deadline,
        };
        (
            Self {
                owner,
                selection,
                transport,
                now,
                state: State::Available,
            },
            Admission(owner),
        )
    }

    pub(crate) fn selection(&self) -> Selection<T> {
        self.selection
    }

    pub(crate) fn has_live_lease(&self) -> bool {
        self.state == State::Issued && (self.now)() < self.selection.deadline
    }

    pub(crate) fn retirement_started(&self) -> bool {
        matches!(self.state, State::Revoking | State::Drained)
    }

    pub(crate) fn generation(&self) -> NonZeroU64 {
        self.owner.generation
    }

    pub(crate) fn admitted_owner(&self, admission: &Admission<'a>) -> Result<&'a OwnerKey, Error> {
        ptr::eq(self.owner, admission.0)
            .then_some(self.owner)
            .ok_or(Error::WrongOwner)
    }

    pub(crate) fn is_drained(&self) -> bool {
        self.state == State::Drained
    }

    /// The peer must come from the authenticated IPC envelope, never the request.
    pub fn issue(
        &mut self,
        admission: Option<&Admission<'a>>,
        peer: Incarnation,
        request: Request,
    ) -> Result<Lease<'a, T>, Error> {
        let admission = admission.ok_or(Error::MissingAdmission)?;
        self.admitted_owner(admission)?;
        if request.provider_generation != self.owner.generation {
            return Err(Error::StaleGeneration);
        }
        if peer != self.selection.updater {
            return Err(Error::WrongUpdater);
        }
        if request.purpose != Purpose::ReleaseMetadata {
            return Err(Error::WrongPurpose);
        }
        if request.circuit != self.selection.circuit {
            return Err(Error::WrongCircuit);
        }
        self.check_deadline()?;
        match self.state {
            State::Available => self.state = State::Issued,
            State::Issued => return Err(Error::Replay),
            State::Revoking | State::Drained => return Err(Error::Revoked),
        }
        Ok(Lease {
            owner: self.owner,
            selection: self.selection,
        })
    }

    /// Resolve the control-plane selection without accepting routing data from IPC.
    pub(crate) fn issue_selected(
        &mut self,
        admission: &Admission<'a>,
        peer: Incarnation,
    ) -> Result<Lease<'a, T>, Error> {
        self.issue(
            Some(admission),
            peer,
            Request {
                provider_generation: self.owner.generation,
                purpose: Purpose::ReleaseMetadata,
                circuit: self.selection.circuit,
            },
        )
    }

    /// The owner polls this on its deadline timer, independently of IPC reads.
    pub fn check_deadline(&mut self) -> Result<(), Error> {
        if (self.now)() >= self.selection.deadline {
            self.revoke();
            return Err(Error::Expired);
        }
        Ok(())
    }

    pub fn revoke(&mut self) {
        self.fence();
    }

    /// The owner alone turns a transport drain into acknowledgment.
    pub fn poll_drain(&mut self) -> Result<Poll<()>, Error> {
        match self.state {
            State::Available | State::Issued => Err(Error::NotRevoked),
            State::Revoking => {
                let result = self.transport.poll_drain();
                if result.is_ready() {
                    self.state = State::Drained;
                }
                Ok(result)
            }
            State::Drained => Ok(Poll::Ready(())),
        }
    }

    pub fn poll_read(
        &mut self,
        lease: &Lease<'a, T>,
        peer: Incarnation,
        output: &mut [u8],
    ) -> Result<Poll<usize>, Error> {
        self.check_io(lease, peer, output.len())?;
        let mut scratch = [0; MAX_IO_BYTES];
        let result = self
            .transport
            .poll_read(self.selection.deadline, &mut scratch[..output.len()]);
        let result = self.finish_io(result, output.len())?;
        if let Poll::Ready(bytes) = result {
            output[..bytes].copy_from_slice(&scratch[..bytes]);
        }
        Ok(result)
    }

    pub fn poll_write(
        &mut self,
        lease: &Lease<'a, T>,
        peer: Incarnation,
        input: &[u8],
    ) -> Result<Poll<usize>, Error> {
        self.check_io(lease, peer, input.len())?;
        let result = self.transport.poll_write(self.selection.deadline, input);
        self.finish_io(result, input.len())
    }

    fn check_io(
        &mut self,
        lease: &Lease<'a, T>,
        peer: Incarnation,
        len: usize,
    ) -> Result<(), Error> {
        if !ptr::eq(self.owner, lease.owner) {
            return Err(Error::WrongOwner);
        }
        if peer != self.selection.updater {
            return Err(Error::WrongUpdater);
        }
        self.check_deadline()?;
        if self.state != State::Issued {
            return Err(Error::Revoked);
        }
        if !(1..=MAX_IO_BYTES).contains(&len) {
            return Err(Error::InvalidLength);
        }
        Ok(())
    }

    fn finish_io(
        &mut self,
        result: Result<Poll<usize>, TransportError>,
        len: usize,
    ) -> Result<Poll<usize>, Error> {
        self.check_deadline()?;
        match result {
            Ok(Poll::Ready(bytes)) if bytes <= len => Ok(Poll::Ready(bytes)),
            Ok(Poll::Pending) => Ok(Poll::Pending),
            _ => {
                self.revoke();
                Err(Error::Transport)
            }
        }
    }
}

impl<T, D: IsolatedDuplex<T>, C> Provider<'_, T, D, C> {
    fn fence(&mut self) {
        if matches!(self.state, State::Available | State::Issued) {
            self.state = State::Revoking;
            self.transport.fence();
        }
    }
}

impl<T, D: IsolatedDuplex<T>, C> Drop for Provider<'_, T, D, C> {
    fn drop(&mut self) {
        self.fence();
    }
}

#[cfg(test)]
mod tests;
