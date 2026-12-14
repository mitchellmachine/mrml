//! Guest-side projection of the launcher-owned Network control path.
//!
//! The startup producer is still required. It must deliver the launcher task
//! identity separately from the updater, stage an already admitted and bound
//! circuit, and send only through the installed control IPC route. The message
//! carries correlation. It cannot create a circuit, grant, or deadline.

use super::driver::{DriverError, OwnerDriver, OwnerHandle, Progress};
use super::{DispatchError, GuestIo, Selected};
use crate::guest_update::IsolatedDuplex;
use mrml_network_lease::guest::{Binding, FRAME_BYTES, Peer};

const MAGIC: [u8; 4] = *b"NWCT";
const VERSION: u8 = 1;
const HEADER_BYTES: usize = 6;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
pub enum Control {
    Install = 1,
    Timer = 2,
    Drain = 3,
    /// Withdraw the staged offer or fence the installed selection.
    Abandon = 4,
    Release = 5,
}

impl Control {
    pub const BYTES: usize = HEADER_BYTES + Binding::BYTES;

    /// Producer format for the already authenticated launcher IPC route.
    pub fn encode(self, binding: Binding) -> [u8; Self::BYTES] {
        let mut bytes = [0; Self::BYTES];
        bytes[..4].copy_from_slice(&MAGIC);
        bytes[4] = VERSION;
        bytes[5] = self as u8;
        bytes[HEADER_BYTES..].copy_from_slice(&binding.encode());
        bytes
    }

    fn decode(bytes: &[u8]) -> Option<(Self, Binding)> {
        let (header, body) = bytes.split_first_chunk::<HEADER_BYTES>()?;
        if header[..4] != MAGIC || header[4] != VERSION {
            return None;
        }
        let kind = match header[5] {
            1 => Self::Install,
            2 => Self::Timer,
            3 => Self::Drain,
            4 => Self::Abandon,
            5 => Self::Release,
            _ => return None,
        };
        Some((kind, Binding::decode(body)?))
    }
}

#[derive(Debug, Eq, PartialEq)]
pub enum ProjectionError {
    Receive,
    InvalidControl,
    InvalidSelection,
    StaleNotification,
    PacketRetirementPending,
    Driver(DriverError),
    Dispatch(DispatchError),
}

#[derive(Debug, Eq, PartialEq)]
pub enum Step<T> {
    UpdaterReply,
    Owner(Progress<T>),
    Released,
}

/// Local owner-side readiness for an exact stream binding.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum LeaseReadinessError {
    NotInstalled,
    BindingMismatch,
    Unavailable,
}

/// One authenticated launch scope. The staged selection is affine and is
/// consumed once. A replacement requires a fresh launch-owned projection.
pub struct Projection<'a, T, D: IsolatedDuplex<T>, C> {
    launcher: Peer,
    offered: Option<Selected<'a, T, D, C>>,
    active: Option<(Binding, OwnerHandle<'a>)>,
    released: Option<Binding>,
    driver: OwnerDriver<'a, T, D, C>,
}

impl<'a, T: Copy + Ord, D: IsolatedDuplex<T>, C: Fn() -> T> Projection<'a, T, D, C> {
    /// Launcher producer contract: separately installed exact task tokens plus
    /// the selected transport and owner clock already retained in Selected.
    /// The caller retains the offer on a rejected route.
    pub fn from_launch(
        updater: Peer,
        launcher: Peer,
        offered: &mut Option<Selected<'a, T, D, C>>,
    ) -> Option<Self> {
        if updater == launcher {
            return None;
        }
        let driver = OwnerDriver::from_launch(updater.task_token())?;
        if let Some(selected) = offered.as_ref() {
            driver.check_offer(selected).ok()?;
        }
        Some(Self {
            launcher,
            driver,
            offered: offered.take(),
            active: None,
            released: None,
        })
    }

    /// Consume one kernel-delivered receipt through the same updater decoder
    /// as the one-shot entry. Control frames are admitted by exact sender.
    pub fn serve_once(&mut self, io: &mut impl GuestIo) -> Result<Step<T>, ProjectionError> {
        self.serve_with_packet_custody(io, false)
    }

    pub(super) fn serve_with_packet_custody(
        &mut self,
        io: &mut impl GuestIo,
        packet_pending: bool,
    ) -> Result<Step<T>, ProjectionError> {
        let mut buffer = [0; FRAME_BYTES];
        let received = io.receive(&mut buffer).ok_or(ProjectionError::Receive)?;
        if received.sender != self.launcher.task_token() {
            self.driver
                .serve_delivered(io, received, &buffer)
                .map_err(ProjectionError::Dispatch)?;
            return Ok(Step::UpdaterReply);
        }
        let (kind, binding) = buffer
            .get(..received.bytes)
            .and_then(Control::decode)
            .ok_or(ProjectionError::InvalidControl)?;
        match kind {
            Control::Install => {
                if !self.matches_offer(binding) {
                    return Err(ProjectionError::InvalidSelection);
                }
                let handle = self
                    .driver
                    .install(&mut self.offered)
                    .map_err(ProjectionError::Driver)?;
                self.active = Some((binding, handle));
                self.progress(&handle)
            }
            Control::Abandon if self.matches_offer(binding) => {
                let handle = self
                    .driver
                    .withdraw(&mut self.offered)
                    .map_err(ProjectionError::Driver)?;
                self.active = Some((binding, handle));
                self.progress(&handle)
            }
            _ => {
                let (_, handle) = self
                    .active
                    .filter(|(active, _)| *active == binding)
                    .ok_or(ProjectionError::StaleNotification)?;
                match kind {
                    Control::Timer | Control::Drain => self.progress(&handle),
                    Control::Abandon => self
                        .driver
                        .abandon(&handle)
                        .map(Step::Owner)
                        .map_err(ProjectionError::Driver),
                    Control::Release => {
                        if packet_pending {
                            return Err(ProjectionError::PacketRetirementPending);
                        }
                        self.driver
                            .release(&handle)
                            .map_err(ProjectionError::Driver)?;
                        self.active = None;
                        self.released = Some(binding);
                        Ok(Step::Released)
                    }
                    Control::Install => unreachable!(),
                }
            }
        }
    }

    pub(super) fn check_live_binding(&self, expected: Binding) -> Result<(), LeaseReadinessError> {
        let (binding, handle) = self.active.ok_or(LeaseReadinessError::NotInstalled)?;
        if binding != expected {
            return Err(LeaseReadinessError::BindingMismatch);
        }
        if !self.driver.has_live_lease(&handle) {
            return Err(LeaseReadinessError::Unavailable);
        }
        Ok(())
    }

    pub(super) fn retirement_started(&self) -> bool {
        self.driver.retirement_started()
    }

    pub(super) fn pending_retirement(&self) -> (bool, bool) {
        self.driver.pending_retirement()
    }

    pub(super) fn released_binding(&self) -> Option<Binding> {
        self.released
    }

    fn matches_offer(&self, binding: Binding) -> bool {
        self.offered.as_ref().and_then(|selected| selected.binding) == Some(binding)
    }

    fn progress(&mut self, handle: &OwnerHandle<'a>) -> Result<Step<T>, ProjectionError> {
        self.driver
            .poll(handle)
            .map(Step::Owner)
            .map_err(ProjectionError::Driver)
    }
}
