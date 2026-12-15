//! Destination preference for a single direct-service group. References:
//! RFC 6724 sections 2 and 6, RFC 10076 section 3.1, and draft-06 section 5.3.

use core::cmp::Reverse;
use core::net::{IpAddr, Ipv6Addr};
use core::num::NonZeroU64;

/// Transport reported by the owner for the selected path to a destination.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PathTransport {
    Native,
    Encapsulated,
}

/// Deprecation of a source observed before dialing.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SourceDeprecation {
    Unknown,
    Preferred,
    Deprecated,
}

/// An address row within one owner's route generation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SelectedSourceIdentity {
    address: IpAddr,
    prefix_len: u8,
    owner_interface: NonZeroU64,
}

/// The source the route owner already selected for a destination. This
/// observation affects ordering only. It neither binds a socket nor admits
/// a route, and is never inferred from DNS.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SelectedSource {
    address: IpAddr,
    prefix_len: u8,
    deprecation: SourceDeprecation,
    path_transport: Option<PathTransport>,
    owner_interface: Option<NonZeroU64>,
}

impl SelectedSource {
    /// Use when the owner knows whether the source is deprecated.
    pub fn new(address: IpAddr, prefix_len: u8, deprecated: bool) -> Option<Self> {
        let deprecation = if deprecated {
            SourceDeprecation::Deprecated
        } else {
            SourceDeprecation::Preferred
        };
        Self::new_with_deprecation(address, prefix_len, deprecation)
    }

    /// An owner with no deprecation observation can still supply its source
    /// address and prefix for the independent ranking rules.
    pub fn new_with_deprecation(
        address: IpAddr,
        prefix_len: u8,
        deprecation: SourceDeprecation,
    ) -> Option<Self> {
        let width = if address.is_ipv4() { 32 } else { 128 };
        if prefix_len > width
            || address.is_unspecified()
            || address.is_multicast()
            || matches!(address, IpAddr::V4(ip) if ip.is_broadcast())
            || matches!(address, IpAddr::V6(ip) if ip.to_ipv4_mapped().is_some())
        {
            return None;
        }
        Some(
            Self {
                address,
                prefix_len,
                deprecation: SourceDeprecation::Unknown,
                path_transport: None,
                owner_interface: None,
            }
            .with_deprecation(deprecation),
        )
    }

    /// Identify the already selected interface in this owner's generation.
    /// Supply this only from the pre-dial source observation.
    pub fn with_owner_interface(mut self, interface: NonZeroU64) -> Self {
        self.owner_interface = Some(interface);
        self
    }

    /// An unscoped source can still rank by address and prefix.
    pub fn identity(self) -> Option<SelectedSourceIdentity> {
        Some(SelectedSourceIdentity {
            address: self.address,
            prefix_len: self.prefix_len,
            owner_interface: self.owner_interface?,
        })
    }

    pub(super) fn with_deprecation(mut self, deprecation: SourceDeprecation) -> Self {
        // RFC 6724 sections 3.2 and 3.4 define these as preferred.
        self.deprecation = if self.address.is_ipv4() || self.address.is_loopback() {
            SourceDeprecation::Preferred
        } else {
            deprecation
        };
        self
    }

    /// Include an already observed path type in RFC 6724 destination ordering.
    /// The observation is specific to this destination and route generation.
    pub fn with_path_transport(mut self, transport: PathTransport) -> Self {
        self.path_transport = Some(transport);
        self
    }

    pub(super) fn has_known_deprecation(self) -> bool {
        self.deprecation != SourceDeprecation::Unknown
    }

    pub(super) fn has_path_transport(self) -> bool {
        self.path_transport.is_some()
    }

    pub(super) fn for_family(self, destination: IpAddr) -> Option<Self> {
        (self.address.is_ipv4() == destination.is_ipv4()).then_some(self)
    }
}

/// Higher entries are better. Field order follows the applicable destination
/// rules. The caller retains DNS order when this key ties.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub(super) struct DestinationPreference {
    scope_matches: bool,
    preferred_source: bool,
    label_matches: bool,
    precedence: u8,
    native_transport: bool,
    scope: Reverse<u8>,
    common_prefix: u8,
}

impl DestinationPreference {
    pub(super) fn of(destination: IpAddr, source: Option<SelectedSource>) -> Self {
        let destination_scope = scope(destination);
        let (precedence, label) = policy(destination);
        let source = source.and_then(|source| source.for_family(destination));
        Self {
            scope_matches: source.is_some_and(|source| scope(source.address) == destination_scope),
            preferred_source: source
                .is_some_and(|source| source.deprecation == SourceDeprecation::Preferred),
            label_matches: source.is_some_and(|source| policy(source.address).1 == label),
            precedence,
            native_transport: source.is_some_and(|source| {
                source.path_transport == Some(PathTransport::Native)
            }),
            scope: Reverse(destination_scope),
            common_prefix: source.map_or(0, |source| {
                common_prefix(source.address, destination).min(source.prefix_len)
            }),
        }
    }

    pub(super) fn with_observed_fields(self, deprecation: bool, path_transport: bool) -> Self {
        Self {
            preferred_source: self.preferred_source && deprecation,
            native_transport: self.native_transport && path_transport,
            ..self
        }
    }

    pub(super) fn for_family_comparison(self) -> Self {
        Self {
            common_prefix: 0,
            ..self
        }
    }
}

fn common_prefix(source: IpAddr, destination: IpAddr) -> u8 {
    match (source, destination) {
        (IpAddr::V4(source), IpAddr::V4(destination)) => {
            (source.to_bits() ^ destination.to_bits()).leading_zeros() as u8
        }
        (IpAddr::V6(source), IpAddr::V6(destination)) => {
            (source.to_bits() ^ destination.to_bits()).leading_zeros() as u8
        }
        _ => 0,
    }
}

fn scope(address: IpAddr) -> u8 {
    if address.is_loopback() {
        return 2;
    }
    match address {
        IpAddr::V4(ip) if ip.is_link_local() => 2,
        IpAddr::V6(ip) if ip.is_unicast_link_local() => 2,
        IpAddr::V6(ip) if ip.segments()[0] & 0xffc0 == 0xfec0 => 5,
        _ => 14,
    }
}

fn policy(address: IpAddr) -> (u8, u8) {
    match address {
        // RFC 6724 treats IPv4 as an IPv4-mapped value for policy lookup.
        IpAddr::V4(_) => (20, 4),
        IpAddr::V6(Ipv6Addr::LOCALHOST) => (50, 0),
        IpAddr::V6(ip) => match ip.segments() {
            [0x2002, ..] => (5, 2),
            [0x2001, 0, ..] => (5, 5),
            [0x3ffe, ..] => (1, 12),
            [0, 0, 0, 0, 0, 0, ..] => (1, 3),
            [prefix, ..] if prefix & 0xfe00 == 0xfc00 => (30, 13),
            [prefix, ..] if prefix & 0xffc0 == 0xfec0 => (1, 11),
            _ => (40, 1),
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn addr(value: &str) -> IpAddr {
        value.parse().unwrap()
    }

    fn source(value: &str, prefix_len: u8) -> SelectedSource {
        SelectedSource::new(addr(value), prefix_len, false).unwrap()
    }

    #[test]
    fn source_scope_deprecation_and_label_precede_destination_precedence() {
        let ipv4 = addr("192.0.2.10");
        let v4_rank = DestinationPreference::of(ipv4, Some(source("192.0.2.1", 24)));
        let global = addr("2001:db8::10");
        let link = source("fe80::1", 64);
        assert!(v4_rank > DestinationPreference::of(global, Some(link)));

        let deprecated = SelectedSource::new(addr("2001:db8::1"), 64, true).unwrap();
        assert!(v4_rank > DestinationPreference::of(global, Some(deprecated)));

        let ula = source("fd00::1", 64);
        assert!(v4_rank > DestinationPreference::of(global, Some(ula)));
        assert!(DestinationPreference::of(addr("fd00::10"), Some(ula)) > v4_rank);
        assert!(DestinationPreference::of(global, Some(source("2001:db8::1", 64))) > v4_rank);
    }

    #[test]
    fn common_prefix_is_capped_and_ignored_between_families() {
        let first = addr("2001:db8:1::a");
        let second = addr("2001:db8:2::a");
        let selected = source("2001:db8:1::1", 64);
        assert!(
            DestinationPreference::of(first, Some(selected))
                > DestinationPreference::of(second, Some(selected))
        );

        let capped = source("2001:db8:1::1", 32);
        assert_eq!(
            DestinationPreference::of(first, Some(capped)),
            DestinationPreference::of(second, Some(capped))
        );
        assert_eq!(
            DestinationPreference::of(first, Some(selected)).for_family_comparison(),
            DestinationPreference::of(second, Some(selected)).for_family_comparison(),
        );
    }
}
