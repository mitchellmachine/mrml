//! Startup links trusted launch custody to the Network projection.

use super::packet::{InstalledPacketIo, PacketPort, PacketReply};
use super::projection::{LeaseReadinessError, Projection, ProjectionError, Step};
use super::{DispatchError, Dispatcher, GuestIo, Receipt, Selected};
use crate::guest_update::IsolatedDuplex;
use core::num::NonZeroU64;
use mrml_network_lease::guest::{Binding, Peer};

/// Identity and endpoint scope installed by the service bootstrap. The control
/// object identifies the guest's receive route. The reply token is task-local
/// and must authorize SIGNAL for the exact reply object.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct InstalledRoutes {
    pub guest: Peer,
    pub launcher: Peer,
    pub updater: Peer,
    pub control_object: NonZeroU64,
    pub reply_object: NonZeroU64,
    pub reply_token: NonZeroU64,
}

/// Correlates release completion without carrying the task-local reply token.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ReleaseCompletion {
    pub binding: Binding,
    pub network: Peer,
    pub launcher: Peer,
    pub updater: Peer,
    pub control_object: NonZeroU64,
    pub reply_object: NonZeroU64,
}

/// Delivery metadata supplied by the receiver's kernel IPC adapter.
pub struct ControlReceipt {
    pub endpoint: NonZeroU64,
    pub receipt: Receipt,
}

/// Implemented by the installed runtime adapter. Authorization must check
/// the kernel's installed task incarnations and receive route, and the reply
/// token's exact object and SIGNAL right. The supplied scope cannot grant them.
pub trait BootstrapIo {
    fn authorizes(&self, routes: &InstalledRoutes) -> bool;
    /// The delivery endpoint and sender must come from the same kernel receipt.
    #[cfg(not(target_os = "uefi"))]
    fn receive_control(
        &mut self,
        routes: &InstalledRoutes,
        frame: &mut [u8],
    ) -> Option<ControlReceipt>;

    #[cfg(target_os = "uefi")]
    fn receive_control(
        &mut self,
        _routes: &InstalledRoutes,
        frame: &mut [u8],
    ) -> Option<ControlReceipt> {
        let delivered = mrml_task_ipc::receive_with_endpoint(frame)?;
        Some(ControlReceipt {
            endpoint: delivered.endpoint,
            receipt: Receipt {
                sender: delivered.sender,
                bytes: delivered.bytes,
            },
        })
    }

    fn reply(&mut self, routes: &InstalledRoutes, frame: &[u8]) -> bool;

    /// Drive idempotent publication on a launcher-directed route and return
    /// only authenticated confirmation of receipt. The adapter must bind the
    /// sender and recipient incarnations and exact route using kernel custody.
    /// The ordinary updater reply path does not provide this confirmation.
    fn poll_release_confirmation(
        &mut self,
        _routes: &InstalledRoutes,
        _completion: ReleaseCompletion,
    ) -> Option<ReleaseCompletion> {
        None
    }
}

struct ScopedRoute<I> {
    scope: InstalledRoutes,
    io: I,
}

impl<I: BootstrapIo> GuestIo for ScopedRoute<I> {
    fn receive(&mut self, frame: &mut [u8]) -> Option<Receipt> {
        if !self.io.authorizes(&self.scope) {
            return None;
        }
        let delivered = self.io.receive_control(&self.scope, frame)?;
        // Projection checks the exact launcher or updater incarnation before
        // decoding. First refuse deliveries from any other inbox route.
        (delivered.endpoint == self.scope.control_object).then_some(delivered.receipt)
    }

    fn reply(&mut self, frame: &[u8]) -> bool {
        self.io.reply(&self.scope, frame)
    }
}

/// An in-process runtime offer. Route readiness and an admitted duplex
/// selection are separate inputs. Neither can come from an IPC frame.
pub struct LaunchHandoff<'a, T, D: IsolatedDuplex<T>, C, I> {
    selection: Option<Selected<'a, T, D, C>>,
    route: ScopedRoute<I>,
}

impl<'a, T, D: IsolatedDuplex<T>, C, I: BootstrapIo> LaunchHandoff<'a, T, D, C, I> {
    pub fn from_installed(
        scope: InstalledRoutes,
        selection: Option<Selected<'a, T, D, C>>,
        io: I,
    ) -> Self {
        Self {
            selection,
            route: ScopedRoute { scope, io },
        }
    }
}

#[derive(Debug, Eq, PartialEq)]
pub enum StartupError {
    MissingHandoff,
    InvalidRoutes,
    MissingSelection,
    InvalidHandoff,
    HandoffOccupied,
    StaleReplacement,
}

/// Local startup diagnostics for the trusted registration consumer.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PacketStartupError {
    AlreadyTaken,
    InvalidRoutes,
    MissingRegistration,
    Lease(LeaseReadinessError),
    RegistrationMismatch,
    EndpointMismatch,
}

/// Locally observed release state of the current startup owner.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum StartupReleaseStatus {
    /// The owner has not completed local release.
    NotReleased,
    /// Local release completed and Launcher confirmation is outstanding.
    AwaitingLauncherConfirmation,
    /// The exact Launcher confirmation arrived. Route withdrawal is separate.
    Confirmed,
}

/// Retained by the guest event loop across authenticated updater and
/// launcher deliveries. An error from a delivery does not release custody.
pub struct Startup<'a, T, D: IsolatedDuplex<T>, C, I> {
    projection: Projection<'a, T, D, C>,
    route: ScopedRoute<I>,
    packet_taken: bool,
    release_confirmed: bool,
}

impl<'a, T: Copy + Ord, D: IsolatedDuplex<T>, C: Fn() -> T, I: BootstrapIo>
    Startup<'a, T, D, C, I>
{
    /// The guest identity is supplied by trusted startup, independently of the
    /// offer. Refusal leaves the routes and selection in the caller's custody.
    /// Success moves them once. The launcher must still deliver exact Install.
    pub fn take_handoff(
        guest: Peer,
        pending: &mut Option<LaunchHandoff<'a, T, D, C, I>>,
    ) -> Result<Self, StartupError> {
        let handoff = pending.as_mut().ok_or(StartupError::MissingHandoff)?;
        let scope = handoff.route.scope;
        if guest != scope.guest
            || guest == scope.launcher
            || guest == scope.updater
            || scope.launcher == scope.updater
            || scope.control_object == scope.reply_object
            || scope.reply_token.get() >> 32 == 0
            || !handoff.route.io.authorizes(&scope)
        {
            return Err(StartupError::InvalidRoutes);
        }
        if handoff.selection.is_none() {
            return Err(StartupError::MissingSelection);
        }
        let projection =
            Projection::from_launch(scope.updater, scope.launcher, &mut handoff.selection)
                .ok_or(StartupError::InvalidHandoff)?;
        let LaunchHandoff { route, .. } = pending.take().ok_or(StartupError::MissingHandoff)?;
        Ok(Self {
            projection,
            route,
            packet_taken: false,
            release_confirmed: false,
        })
    }

    /// Reports recorded release state of this startup, including before a
    /// packet adapter joins. Reading it does not publish or consume a receipt.
    pub fn release_status(&self) -> StartupReleaseStatus {
        if self.release_confirmed {
            StartupReleaseStatus::Confirmed
        } else if self.projection.released_binding().is_some() {
            StartupReleaseStatus::AwaitingLauncherConfirmation
        } else {
            StartupReleaseStatus::NotReleased
        }
    }

    /// Retry publication after local release. Keep the old route and its
    /// custody until the installed adapter confirms receipt of this record.
    pub fn poll_release_completion(&mut self) -> bool {
        if self.release_confirmed {
            return true;
        }
        let Some(binding) = self.projection.released_binding() else {
            return false;
        };
        let scope = self.route.scope;
        if !self.route.io.authorizes(&scope) {
            return false;
        }
        let completion = ReleaseCompletion {
            binding,
            network: scope.guest,
            launcher: scope.launcher,
            updater: scope.updater,
            control_object: scope.control_object,
            reply_object: scope.reply_object,
        };
        self.release_confirmed =
            self.route.io.poll_release_confirmation(&scope, completion) == Some(completion);
        self.release_confirmed
    }

    /// Re-offer to the same guest after the authenticated owner released the
    /// old selection. A packet port already taken has its own retirement path.
    /// Refusal leaves both the old startup and the replacement in custody.
    pub fn replace_handoff(
        &mut self,
        pending: &mut Option<LaunchHandoff<'a, T, D, C, I>>,
    ) -> Result<(), StartupError> {
        let released = self
            .projection
            .released_binding()
            .filter(|_| self.release_confirmed && !self.packet_taken)
            .ok_or(StartupError::HandoffOccupied)?;
        let handoff = pending.as_ref().ok_or(StartupError::MissingHandoff)?;
        let binding = handoff
            .selection
            .as_ref()
            .ok_or(StartupError::MissingSelection)?
            .binding
            .ok_or(StartupError::InvalidHandoff)?;
        if binding.operation.provider_generation <= released.operation.provider_generation {
            return Err(StartupError::StaleReplacement);
        }
        *self = Self::take_handoff(self.route.scope.guest, pending)?;
        Ok(())
    }

    /// Join the stream lifecycle and the exact packet adapter from startup.
    /// A refusal returns the startup and leaves the adapter in the offer.
    pub fn with_packet_port<P: InstalledPacketIo>(
        mut self,
        expected: Binding,
        installed: &mut Option<P>,
    ) -> Result<PacketStartup<'a, T, D, C, I, P>, (Self, PacketStartupError)> {
        match self.take_packet_port(expected, installed) {
            Ok(packet) => Ok(PacketStartup {
                startup: self,
                packet,
                binding: expected,
            }),
            Err(error) => Err((self, error)),
        }
    }

    pub(super) fn take_packet_port<P: InstalledPacketIo>(
        &mut self,
        expected: Binding,
        installed: &mut Option<P>,
    ) -> Result<PacketPort<P>, PacketStartupError> {
        let scope = self.route.scope;
        if self.packet_taken {
            return Err(PacketStartupError::AlreadyTaken);
        }
        if !self.route.io.authorizes(&scope) {
            return Err(PacketStartupError::InvalidRoutes);
        }
        let offer = installed
            .as_ref()
            .ok_or(PacketStartupError::MissingRegistration)?;
        self.projection
            .check_live_binding(expected)
            .map_err(PacketStartupError::Lease)?;
        if !offer.authorizes_startup(&scope, expected) {
            return Err(PacketStartupError::RegistrationMismatch);
        }
        let port = PacketPort::take_installed(scope.guest, scope.updater, installed)
            .ok_or(PacketStartupError::EndpointMismatch)?;
        self.packet_taken = true;
        Ok(port)
    }

    pub fn serve_once(&mut self) -> Result<Step<T>, ProjectionError> {
        self.projection.serve_once(&mut self.route)
    }
}

/// Locally observed lifecycle of a joined packet and stream startup.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PacketLifecycle {
    /// Startup has issued the stream and has yet to observe retirement.
    Running { delivery_pending: bool },
    /// The stream has been fenced and Network still holds custody.
    Stopping { delivery_pending: bool },
    /// Local release completed and Launcher confirmation is outstanding.
    AwaitingReleaseConfirmation,
    /// Confirmation arrived and the caller can take the adapter back.
    ReadyToReturn,
}

/// Local lifecycle and stream retirement obligations observed by Network.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PacketLifecycleSnapshot {
    pub lifecycle: PacketLifecycle,
    /// Network has fenced the stream and still awaits the transport's drain.
    pub transport_drain_pending: bool,
    /// The updater still needs the final retirement reply from this owner.
    pub updater_retirement_reply_pending: bool,
}

/// Owns the stream and its packet adapter until both can be released.
pub struct PacketStartup<'a, T, D: IsolatedDuplex<T>, C, I, P> {
    startup: Startup<'a, T, D, C, I>,
    packet: PacketPort<P>,
    binding: Binding,
}

impl<'a, T: Copy + Ord, D: IsolatedDuplex<T>, C: Fn() -> T, I: BootstrapIo, P: InstalledPacketIo>
    PacketStartup<'a, T, D, C, I, P>
{
    /// Reads local state without checking the clock, polling transport or
    /// requesting a Launcher receipt. A successful adapter return consumes
    /// this owner, so route withdrawal is observed by the Launcher.
    pub fn lifecycle(&self) -> PacketLifecycle {
        match self.startup.release_status() {
            StartupReleaseStatus::Confirmed => return PacketLifecycle::ReadyToReturn,
            StartupReleaseStatus::AwaitingLauncherConfirmation => {
                return PacketLifecycle::AwaitingReleaseConfirmation;
            }
            StartupReleaseStatus::NotReleased => {}
        }

        let delivery_pending = self.packet.has_pending_delivery();
        if self.startup.projection.retirement_started() {
            PacketLifecycle::Stopping { delivery_pending }
        } else {
            PacketLifecycle::Running { delivery_pending }
        }
    }

    /// Copies the current owner's state. Receipt and transport custody stay
    /// with the owner, and the clock and transport are left unpolled.
    pub fn lifecycle_snapshot(&self) -> PacketLifecycleSnapshot {
        let (transport_drain_pending, updater_retirement_reply_pending) =
            self.startup.projection.pending_retirement();
        PacketLifecycleSnapshot {
            lifecycle: self.lifecycle(),
            transport_drain_pending,
            updater_retirement_reply_pending,
        }
    }

    /// New sends require a live stream and startup route. An outstanding
    /// delivery still retires through the exact packet adapter.
    pub fn dispatch_packet(&mut self, frame: &[u8]) -> Result<PacketReply, DispatchError> {
        let startup = &self.startup;
        self.packet.dispatch_while(frame, || {
            startup.projection.check_live_binding(self.binding).is_ok()
                && startup.route.io.authorizes(&startup.route.scope)
        })
    }

    pub fn serve_once(&mut self) -> Result<Step<T>, ProjectionError> {
        self.startup
            .projection
            .serve_with_packet_custody(&mut self.startup.route, self.packet.has_pending_delivery())
    }

    pub fn poll_release_completion(&mut self) -> bool {
        self.startup.poll_release_completion()
    }

    /// Return the exact adapter after packet retirement and authenticated
    /// stream release. The caller still owns any kernel route withdrawal.
    pub fn into_retired_io(self) -> Result<P, Self> {
        if !self.startup.release_confirmed || self.packet.has_pending_delivery() {
            return Err(self);
        }
        Ok(self.packet.into_io())
    }
}

/// The raw task entry retains the historical one-shot service. Its route and
/// peer arguments cannot supply a selection or construct a LaunchHandoff.
pub fn serve_uninstalled(updater: u64, io: &mut impl GuestIo) -> Result<(), DispatchError> {
    Dispatcher::from_launch(updater)
        .ok_or(DispatchError::UnexpectedPeer)?
        .serve_once(io)
}
