//! Offline projection of an already selected owner's IPv6 address row.
//! The future collector provides decoded fields, never a raw native layout.

use core::net::{Ipv6Addr, SocketAddr};
use core::num::NonZeroU64;
use core::time::Duration;

use mrml_runtime::Instant;

use crate::happy_eyeballs::{
    DirectTransport, SelectedSource, SelectedSourceIdentity, SourceDeprecation,
    SourceDeprecationObservation,
};

/// Linux flags from the selected address row after ABI decoding.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct LinuxIpv6AddressFlags {
    pub deprecated: bool,
    pub tentative: bool,
    pub dad_failed: bool,
    pub optimistic: bool,
}

/// IPv6 address state decoded from Windows NL_DAD_STATE.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum WindowsDadState {
    Invalid,
    Tentative,
    Duplicate,
    Deprecated,
    Preferred,
    Unknown,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AddressRowState {
    Linux(LinuxIpv6AddressFlags),
    Windows {
        dad_state: WindowsDadState,
        skip_as_source: bool,
    },
}

impl AddressRowState {
    fn deprecation(self) -> Option<SourceDeprecation> {
        match self {
            Self::Linux(flags) if !(flags.tentative || flags.dad_failed || flags.optimistic) => {
                Some(if flags.deprecated {
                    SourceDeprecation::Deprecated
                } else {
                    SourceDeprecation::Preferred
                })
            }
            Self::Windows {
                dad_state: WindowsDadState::Preferred,
                skip_as_source: false,
            } => Some(SourceDeprecation::Preferred),
            Self::Windows {
                dad_state: WindowsDadState::Deprecated,
                skip_as_source: false,
            } => Some(SourceDeprecation::Deprecated),
            _ => None,
        }
    }
}

/// Remaining seconds in the native address row. Both records use u32::MAX
/// for infinity. A missing lifetime is represented by an absent pair.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct AddressLifetimes {
    pub preferred_seconds: u32,
    pub valid_seconds: u32,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Ipv6AddressRow<G> {
    pub generation: G,
    pub address: Ipv6Addr,
    pub prefix_len: u8,
    /// Same interface namespace as the owner's already selected source.
    pub owner_interface: NonZeroU64,
    pub state: AddressRowState,
    pub lifetimes: Option<AddressLifetimes>,
}

/// The owner binds this input to its route view and checks that view before
/// and after collection. This value does not supply a route or open a socket.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct OwnerAddressRead<G> {
    pub generation: G,
    pub endpoint: SocketAddr,
    pub transport: DirectTransport,
    pub source: SelectedSourceIdentity,
    /// Local monotonic time captured at or before the address read.
    pub sampled_at: Instant,
    /// Freshness budget for this owner observation.
    pub owner_freshness: Duration,
}

impl<G: Copy + Eq> OwnerAddressRead<G> {
    /// Return an observation only for a coherent, matching address row.
    /// None leaves deprecation unknown to the existing snapshot.
    pub fn deprecation_observation(
        &self,
        row: Ipv6AddressRow<G>,
    ) -> Option<SourceDeprecationObservation<G>> {
        if row.generation != self.generation || !self.endpoint.is_ipv6() {
            return None;
        }

        let source = SelectedSource::new_with_deprecation(
            row.address.into(),
            row.prefix_len,
            SourceDeprecation::Unknown,
        )?
        .with_owner_interface(row.owner_interface)
        .identity()?;
        if source != self.source {
            return None;
        }

        let deprecation = row.state.deprecation()?;
        let AddressLifetimes {
            preferred_seconds,
            valid_seconds,
        } = row.lifetimes?;
        if valid_seconds == 0 || preferred_seconds > valid_seconds {
            return None;
        }

        let seconds = match deprecation {
            SourceDeprecation::Preferred if preferred_seconds != 0 => preferred_seconds,
            SourceDeprecation::Deprecated if preferred_seconds == 0 => valid_seconds,
            _ => return None,
        };
        let valid_for = if seconds == u32::MAX {
            self.owner_freshness
        } else {
            // Spend a whole tick for native fields reported in whole seconds.
            // A value at the one-second boundary cannot establish freshness.
            let conservative_seconds = u64::from(seconds.saturating_sub(1));
            self.owner_freshness.min(Duration::from_secs(conservative_seconds))
        };
        if valid_for.is_zero() {
            return None;
        }

        Some(SourceDeprecationObservation {
            generation: self.generation,
            endpoint: self.endpoint,
            transport: self.transport,
            source,
            deprecation,
            observed_at: self.sampled_at,
            valid_for,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fixture() -> (OwnerAddressRead<u64>, Ipv6AddressRow<u64>) {
        let address: Ipv6Addr = "2001:db8:1::2".parse().unwrap();
        let owner_interface = NonZeroU64::new(4).unwrap();
        let source = SelectedSource::new_with_deprecation(
            address.into(),
            64,
            SourceDeprecation::Unknown,
        )
        .unwrap()
        .with_owner_interface(owner_interface)
        .identity()
        .unwrap();
        (
            OwnerAddressRead {
                generation: 42,
                endpoint: "[2001:db8:2::3]:443".parse().unwrap(),
                transport: DirectTransport::Tcp,
                source,
                sampled_at: Instant::now(),
                owner_freshness: Duration::from_secs(10),
            },
            Ipv6AddressRow {
                generation: 42,
                address,
                prefix_len: 64,
                owner_interface,
                state: AddressRowState::Linux(LinuxIpv6AddressFlags::default()),
                lifetimes: Some(AddressLifetimes {
                    preferred_seconds: 3,
                    valid_seconds: 30,
                }),
            },
        )
    }

    #[test]
    fn preferred_and_deprecated_rows_preserve_owner_binding_and_lifetime() {
        let (owner, row) = fixture();
        for state in [
            row.state,
            AddressRowState::Windows {
                dad_state: WindowsDadState::Preferred,
                skip_as_source: false,
            },
        ] {
            let observation = owner
                .deprecation_observation(Ipv6AddressRow { state, ..row })
                .unwrap();
            assert_eq!(observation.generation, owner.generation);
            assert_eq!(observation.source, owner.source);
            assert_eq!(observation.endpoint, owner.endpoint);
            assert_eq!(observation.transport, owner.transport);
            assert_eq!(observation.observed_at, owner.sampled_at);
            assert_eq!(observation.deprecation, SourceDeprecation::Preferred);
            assert_eq!(observation.valid_for, Duration::from_secs(2));
        }

        for state in [
            AddressRowState::Linux(LinuxIpv6AddressFlags {
                deprecated: true,
                ..LinuxIpv6AddressFlags::default()
            }),
            AddressRowState::Windows {
                dad_state: WindowsDadState::Deprecated,
                skip_as_source: false,
            },
        ] {
            let observation = owner
                .deprecation_observation(Ipv6AddressRow {
                    state,
                    lifetimes: Some(AddressLifetimes {
                        preferred_seconds: 0,
                        valid_seconds: 4,
                    }),
                    ..row
                })
                .unwrap();
            assert_eq!(observation.deprecation, SourceDeprecation::Deprecated);
            assert_eq!(observation.valid_for, Duration::from_secs(3));
        }

        let infinity = Ipv6AddressRow {
            lifetimes: Some(AddressLifetimes {
                preferred_seconds: u32::MAX,
                valid_seconds: u32::MAX,
            }),
            ..row
        };
        assert_eq!(
            owner.deprecation_observation(infinity).unwrap().valid_for,
            owner.owner_freshness
        );
    }

    #[test]
    fn mismatched_or_incomplete_native_rows_leave_deprecation_unknown() {
        let (owner, row) = fixture();
        for different_row in [
            Ipv6AddressRow { generation: 41, ..row },
            Ipv6AddressRow { address: "2001:db8:1::3".parse().unwrap(), ..row },
            Ipv6AddressRow { owner_interface: NonZeroU64::new(5).unwrap(), ..row },
            Ipv6AddressRow { prefix_len: 56, ..row },
            Ipv6AddressRow { lifetimes: None, ..row },
        ] {
            assert_eq!(owner.deprecation_observation(different_row), None);
        }

        for state in [
            AddressRowState::Linux(LinuxIpv6AddressFlags {
                tentative: true,
                ..LinuxIpv6AddressFlags::default()
            }),
            AddressRowState::Linux(LinuxIpv6AddressFlags {
                dad_failed: true,
                ..LinuxIpv6AddressFlags::default()
            }),
            AddressRowState::Linux(LinuxIpv6AddressFlags {
                optimistic: true,
                ..LinuxIpv6AddressFlags::default()
            }),
            AddressRowState::Windows {
                dad_state: WindowsDadState::Duplicate,
                skip_as_source: false,
            },
            AddressRowState::Windows {
                dad_state: WindowsDadState::Unknown,
                skip_as_source: false,
            },
            AddressRowState::Windows {
                dad_state: WindowsDadState::Preferred,
                skip_as_source: true,
            },
            // The state says deprecated, but the row still has preferred life.
            AddressRowState::Windows {
                dad_state: WindowsDadState::Deprecated,
                skip_as_source: false,
            },
        ] {
            assert_eq!(
                owner.deprecation_observation(Ipv6AddressRow { state, ..row }),
                None
            );
        }

        for (preferred_seconds, valid_seconds) in [(0, 0), (4, 3), (0, 30), (1, 30)] {
            assert_eq!(
                owner.deprecation_observation(Ipv6AddressRow {
                    lifetimes: Some(AddressLifetimes {
                        preferred_seconds,
                        valid_seconds,
                    }),
                    ..row
                }),
                None
            );
        }

        let elapsed_owner_view = OwnerAddressRead {
            owner_freshness: Duration::ZERO,
            ..owner
        };
        assert_eq!(elapsed_owner_view.deprecation_observation(row), None);
    }
}
