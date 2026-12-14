//! Owner-side driver for one launch-admitted updater selection.

use super::{
    DispatchError, DispatchSelection, Dispatcher, GuestIo, Incarnation, Receipt, Selected,
};
use crate::guest_update::{Error, IsolatedDuplex, OwnerKey};
use core::{ptr, task::Poll};

/// Wake and retirement authority for the exact owner installed in this slot.
/// A stale handle keeps its original identity even at equal numeric generations.
#[derive(Clone, Copy)]
pub struct OwnerHandle<'a>(&'a OwnerKey);

#[derive(Debug, Eq, PartialEq)]
pub enum Progress<T> {
    /// Arm or retain the wake at this original owner-clock deadline.
    Armed(T),
    /// Keep the slot occupied and wait for transport progress.
    Draining,
    /// The exact transport has acknowledged drain. Release is now possible.
    Drained,
}

#[derive(Debug, Eq, PartialEq)]
pub enum DriverError {
    Occupied,
    MissingSelection,
    UnboundSelection,
    WrongUpdater,
    WrongOwner,
    AlreadyDispatched,
    DrainPending,
    RetirementReplyPending,
    Provider(Error),
}

/// The Network event loop owns this slot across frames, timer wakes, and drain
/// wakes. Only the trusted launch adapter can install an admitted selection.
pub struct OwnerDriver<'a, T, D: IsolatedDuplex<T>, C> {
    expected: u64,
    updater: Incarnation,
    slot: Option<(OwnerHandle<'a>, Selected<'a, T, D, C>)>,
}

impl<'a, T: Copy + Ord, D: IsolatedDuplex<T>, C: Fn() -> T> OwnerDriver<'a, T, D, C> {
    pub fn from_launch(expected: u64) -> Option<Self> {
        let launch = Dispatcher::from_launch(expected)?;
        Some(Self {
            expected,
            updater: launch.updater,
            slot: None,
        })
    }

    /// The launcher supplies a fresh bound selection through this control-plane
    /// seam. Refusal leaves the offered transport in the caller's custody.
    pub fn install(
        &mut self,
        offer: &mut Option<Selected<'a, T, D, C>>,
    ) -> Result<OwnerHandle<'a>, DriverError> {
        self.retain_offer(offer, false)
    }

    /// Take custody of a withdrawn startup offer after fencing its transport.
    pub(super) fn withdraw(
        &mut self,
        offer: &mut Option<Selected<'a, T, D, C>>,
    ) -> Result<OwnerHandle<'a>, DriverError> {
        self.retain_offer(offer, true)
    }

    fn retain_offer(
        &mut self,
        offer: &mut Option<Selected<'a, T, D, C>>,
        withdraw: bool,
    ) -> Result<OwnerHandle<'a>, DriverError> {
        if self.slot.is_some() {
            return Err(DriverError::Occupied);
        }
        let selected = offer.as_mut().ok_or(DriverError::MissingSelection)?;
        let handle = self.check_offer(selected)?;
        if withdraw {
            selected.revoke();
        }
        self.slot = offer.take().map(|selected| (handle, selected));
        Ok(handle)
    }

    pub(super) fn check_offer(
        &self,
        selected: &Selected<'a, T, D, C>,
    ) -> Result<OwnerHandle<'a>, DriverError> {
        if selected.binding.is_none() {
            return Err(DriverError::UnboundSelection);
        }
        if selected.provider.selection().updater != self.updater {
            return Err(DriverError::WrongUpdater);
        }
        if selected.last_sequence != 0 {
            return Err(DriverError::AlreadyDispatched);
        }
        let owner = selected
            .provider
            .admitted_owner(&selected.admission)
            .map_err(DriverError::Provider)?;
        Ok(OwnerHandle(owner))
    }

    /// Called from the owner loop on timer or drain readiness, including when
    /// there is no client IPC. A wake only causes a poll of the owned transport.
    pub fn poll(&mut self, handle: &OwnerHandle<'a>) -> Result<Progress<T>, DriverError> {
        let selected = self.selected(handle)?;
        match selected.poll_retirement() {
            Ok(Poll::Pending) => Ok(Progress::Draining),
            Ok(Poll::Ready(())) => Ok(Progress::Drained),
            Err(Error::NotRevoked) => Ok(Progress::Armed(selected.provider.selection().deadline)),
            Err(error) => Err(DriverError::Provider(error)),
        }
    }

    /// The trusted route can notify the owner that the updater disappeared.
    pub fn abandon(&mut self, handle: &OwnerHandle<'a>) -> Result<Progress<T>, DriverError> {
        let selected = self.selected(handle)?;
        selected.revoke();
        // The trusted owner has reported that no updater remains to receive a reply.
        selected.retire_reply_pending = false;
        self.poll(handle)
    }

    /// Serve one delivered frame through the same owner. The event loop calls
    /// this after receive readiness. An empty slot replies unavailable.
    pub fn serve_once(&mut self, io: &mut impl GuestIo) -> Result<(), DispatchError> {
        self.dispatcher().serve_once(io)
    }

    pub(super) fn serve_delivered(
        &mut self,
        io: &mut impl GuestIo,
        received: Receipt,
        input: &[u8],
    ) -> Result<(), DispatchError> {
        self.dispatcher().serve_delivered(io, received, input)
    }

    fn dispatcher(&mut self) -> Dispatcher<'_> {
        Dispatcher {
            expected: self.expected,
            updater: self.updater,
            selected: self
                .slot
                .as_mut()
                .map(|(_, selected)| selected as &mut dyn DispatchSelection),
        }
    }

    /// Release only after the exact owner observed drain. If a client is still
    /// waiting for its retirement reply, retain the slot to serve that reply.
    pub fn release(&mut self, handle: &OwnerHandle<'a>) -> Result<(), DriverError> {
        let selected = self.selected(handle)?;
        if !selected.provider.is_drained() {
            return Err(DriverError::DrainPending);
        }
        if selected.retire_reply_pending {
            return Err(DriverError::RetirementReplyPending);
        }
        self.slot = None;
        Ok(())
    }

    pub(super) fn has_live_lease(&self, handle: &OwnerHandle<'a>) -> bool {
        self.slot.as_ref().is_some_and(|(installed, selected)| {
            ptr::eq(installed.0, handle.0) && selected.provider.has_live_lease()
        })
    }

    pub(super) fn retirement_started(&self) -> bool {
        self.slot
            .as_ref()
            .is_some_and(|(_, selected)| selected.provider.retirement_started())
    }

    /// Outstanding transport drain and updater retirement reply, in that order.
    pub(super) fn pending_retirement(&self) -> (bool, bool) {
        self.slot.as_ref().map_or((false, false), |(_, selected)| {
            (
                selected.provider.retirement_started() && !selected.provider.is_drained(),
                selected.retire_reply_pending,
            )
        })
    }

    fn selected(
        &mut self,
        handle: &OwnerHandle<'a>,
    ) -> Result<&mut Selected<'a, T, D, C>, DriverError> {
        let (installed, selected) = self.slot.as_mut().ok_or(DriverError::MissingSelection)?;
        if !ptr::eq(installed.0, handle.0) {
            return Err(DriverError::WrongOwner);
        }
        Ok(selected)
    }
}
