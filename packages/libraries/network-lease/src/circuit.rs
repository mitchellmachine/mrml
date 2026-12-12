//! Correlation shared by Network and a consumer of an owner-held circuit.
//! These records are comparisons, independent of route or circuit authority.

use core::num::{NonZeroU16, NonZeroU64};

use crate::guest::{Binding, Peer};

/// Incarnations and both directed endpoint objects. The owner must establish
/// the requester-to-Network direction and its reverse from actual custody.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CircuitRoute {
    pub requester: Peer,
    pub network: Peer,
    pub launcher: Peer,
    pub control_object: NonZeroU64,
    pub reply_object: NonZeroU64,
}

/// Exact operation and destination in the existing owner's clock domain.
/// Possession of this value conveys no admission or capability.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CircuitScope<'h, T> {
    pub route: CircuitRoute,
    pub binding: Binding,
    pub host: &'h str,
    pub port: NonZeroU16,
    pub isolation: NonZeroU64,
    pub deadline: T,
}
