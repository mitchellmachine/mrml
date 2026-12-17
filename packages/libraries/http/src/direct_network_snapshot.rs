use core::net::{Ipv4Addr, SocketAddr};
use core::sync::atomic::{AtomicUsize, Ordering};
use core::time::Duration;

use mrml_runtime::{Instant, RouteChangeMonitor, Shared};

use crate::{Client, Url, dns::EncryptedResolver};
use crate::direct_socket::{DirectSocketProvider, SocketRoute};

use super::{
    DirectResponse, DirectRoutePolicy, DirectTransport, HappyEyeballsError, Nat64Prefix,
    SelectedSource, SelectedSourceIdentity, SourceDeprecation,
};

/// An existing owner's pre-dial address-lifetime observation. The generation
/// and address row must come from the same route view as the selected source.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SourceDeprecationObservation<G> {
    pub generation: G,
    pub endpoint: SocketAddr,
    pub transport: DirectTransport,
    pub source: SelectedSourceIdentity,
    pub deprecation: SourceDeprecation,
    /// Sample at or before reading the address state, on the local monotonic clock.
    pub observed_at: Instant,
    /// Time for which the observation is current, measured from observed_at.
    /// Bound this by address validity and any earlier deprecation transition.
    pub valid_for: Duration,
}

/// Supplies the configured resolver and route observations for an existing
/// direct admission policy. A generation identifies the network, resolver,
/// path observations and admission policy together in this owner's namespace.
/// The owner must invalidate it on any relevant change and must not reuse it.
pub trait DirectNetworkOwner: DirectRoutePolicy {
    type Generation: Copy + Eq;

    /// The current generation, or None if this owner has no active network.
    fn active_generation(&self) -> Option<Self::Generation>;

    /// Return only the resolver configured for this exact generation.
    fn resolver_for_generation(
        &self,
        generation: Self::Generation,
    ) -> Option<Shared<EncryptedResolver>>;

    /// Return the independently observed address state for this route.
    /// Leave it absent when the observed row or its lifetime is unavailable.
    fn source_deprecation_for_generation(
        &self,
        _generation: Self::Generation,
        _endpoint: SocketAddr,
        _transport: DirectTransport,
    ) -> Option<SourceDeprecationObservation<Self::Generation>> {
        None
    }

    /// Return a provider confined to the same generation as the resolver.
    /// The provider must report retirement from the worker threads as well.
    /// A missing provider makes the owned-socket entry point unavailable.
    fn sockets_for_generation(
        &self,
        _generation: Self::Generation,
    ) -> Option<Shared<dyn DirectSocketProvider>> {
        None
    }
}

/// Tracks notifications from one existing platform route observation scope.
/// Register that scope's notifications before collecting owner state. Also
/// invalidate on changes to the resolver or admission that the scope covers.
/// Notifications can only invalidate. They do not establish socket binding
/// or guarantee that the OS has delivered every event.
pub struct DirectNetworkChanges {
    revision: AtomicUsize,
}

impl Default for DirectNetworkChanges {
    fn default() -> Self {
        Self {
            revision: AtomicUsize::new(1),
        }
    }
}

impl DirectNetworkChanges {
    /// Invalidate previously observed owner state after a reported change.
    pub fn invalidate(&self) {
        let mut revision = self.revision.load(Ordering::Acquire);
        while revision != 0 {
            let next = revision.checked_add(1).unwrap_or(0);
            match self.revision.compare_exchange_weak(
                revision,
                next,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => return,
                Err(current) => revision = current,
            }
        }
    }

    /// Stop using this event source after shutdown or a gap in observation.
    /// Start a new subscription and collect fresh owner state to recover.
    pub fn retire(&self) {
        self.revision.store(0, Ordering::Release);
    }

    /// Sample the existing owner within a single observation revision.
    /// Collect current, already admitted state from the same platform scope
    /// that feeds these notifications.
    pub fn observe<O: DirectNetworkOwner>(
        &self,
        collect: impl FnOnce() -> Result<O, HappyEyeballsError>,
    ) -> Result<ObservedDirectNetwork<'_, O>, HappyEyeballsError> {
        self.observe_inner(None, collect)
    }

    /// Also check a read-only host monitor that was subscribed before
    /// sampling this owner. A host event or monitor failure invalidates the
    /// view. The caller still owns socket, resolver and admission bindings.
    pub fn observe_with_host_routes<'a, O: DirectNetworkOwner>(
        &'a self,
        host_routes: &'a RouteChangeMonitor,
        collect: impl FnOnce() -> Result<O, HappyEyeballsError>,
    ) -> Result<ObservedDirectNetwork<'a, O>, HappyEyeballsError> {
        self.observe_inner(Some(host_routes), collect)
    }

    fn observe_inner<'a, O: DirectNetworkOwner>(
        &'a self,
        host_routes: Option<&'a RouteChangeMonitor>,
        collect: impl FnOnce() -> Result<O, HappyEyeballsError>,
    ) -> Result<ObservedDirectNetwork<'a, O>, HappyEyeballsError> {
        let stamp = ObservationStamp {
            changes: self,
            host_routes,
            revision: self.revision.load(Ordering::Acquire),
        };
        if !stamp.is_current() {
            return Err(HappyEyeballsError::NetworkChanged);
        }
        let owner = collect();
        if !stamp.is_current() {
            return Err(HappyEyeballsError::NetworkChanged);
        }
        Ok(ObservedDirectNetwork {
            owner: owner?,
            stamp,
        })
    }
}

#[derive(Clone, Copy)]
struct ObservationStamp<'a> {
    changes: &'a DirectNetworkChanges,
    host_routes: Option<&'a RouteChangeMonitor>,
    revision: usize,
}

impl ObservationStamp<'_> {
    fn is_current(self) -> bool {
        self.revision != 0
            && self.host_routes.is_none_or(RouteChangeMonitor::is_current)
            && self.changes.revision.load(Ordering::Acquire) == self.revision
    }
}

/// An existing owner sampled under a platform notification revision.
pub struct ObservedDirectNetwork<'a, O: DirectNetworkOwner> {
    owner: O,
    stamp: ObservationStamp<'a>,
}

impl<O: DirectNetworkOwner> ObservedDirectNetwork<'_, O> {
    /// Capture the owner generation and keep checking the observation
    /// revision throughout the request.
    pub fn snapshot(&mut self) -> Result<DirectNetworkSnapshot<'_, O>, HappyEyeballsError> {
        if !self.stamp.is_current() {
            return Err(HappyEyeballsError::NetworkChanged);
        }
        DirectNetworkSnapshot::capture_with_observation(&mut self.owner, Some(self.stamp))
    }
}

/// A borrowed view of one existing policy and its generation's resolver.
/// Capture conveys no socket rights. The owner remains responsible for
/// binding actual resolver and destination sockets to its network.
pub struct DirectNetworkSnapshot<'a, O: DirectNetworkOwner> {
    route: SnapshotRoute<'a, O>,
    resolver: Shared<EncryptedResolver>,
}

impl<'a, O: DirectNetworkOwner> DirectNetworkSnapshot<'a, O> {
    pub fn capture(owner: &'a mut O) -> Result<Self, HappyEyeballsError> {
        Self::capture_with_observation(owner, None)
    }

    fn capture_with_observation(
        owner: &'a mut O,
        observation: Option<ObservationStamp<'a>>,
    ) -> Result<Self, HappyEyeballsError> {
        let generation = owner
            .active_generation()
            .ok_or(HappyEyeballsError::NetworkChanged)?;
        let mut route = SnapshotRoute {
            owner,
            generation,
            observation,
        };
        if !route.network_is_current() {
            return Err(HappyEyeballsError::NetworkChanged);
        }
        let resolver = route
            .observe(|owner| owner.resolver_for_generation(generation))?
            .ok_or(HappyEyeballsError::Discovery)?;
        Ok(Self { route, resolver })
    }

    /// The captured generation. Use a checked observation to test freshness.
    pub fn generation(&self) -> O::Generation {
        self.route.generation
    }

    /// Read the owner's source and path selection. None means the current
    /// owner supplied no source. Missing or stale address-lifetime evidence
    /// leaves IPv6 deprecation unknown. A stale generation returns an error.
    pub fn selected_source(
        &self,
        endpoint: SocketAddr,
        transport: DirectTransport,
    ) -> Result<Option<SelectedSource>, HappyEyeballsError> {
        self.route.checked_selected_source(endpoint, transport, Instant::elapsed)
    }
}

// Keep the adapter private so a snapshot's route cannot be paired with a
// separately configured resolver through the legacy direct API.
struct SnapshotRoute<'a, O: DirectNetworkOwner> {
    owner: &'a mut O,
    generation: O::Generation,
    observation: Option<ObservationStamp<'a>>,
}

impl<O: DirectNetworkOwner> SnapshotRoute<'_, O> {
    fn generation_is_current(&self) -> bool {
        self.owner.active_generation() == Some(self.generation)
            && self.observation.is_none_or(ObservationStamp::is_current)
    }

    fn checked_selected_source(
        &self,
        endpoint: SocketAddr,
        transport: DirectTransport,
        age: impl FnOnce(Instant) -> Duration,
    ) -> Result<Option<SelectedSource>, HappyEyeballsError> {
        self.observe(|owner| {
            let source = owner.selected_source(endpoint, transport)?;
            let deprecation = source
                .identity()
                .and_then(|identity| {
                    owner
                        .source_deprecation_for_generation(self.generation, endpoint, transport)
                        .filter(|observation| {
                            observation.generation == self.generation
                                && observation.endpoint == endpoint
                                && observation.transport == transport
                                && observation.source == identity
                                && age(observation.observed_at) < observation.valid_for
                        })
                        .map(|observation| observation.deprecation)
                })
                .unwrap_or(SourceDeprecation::Unknown);
            Some(source.with_deprecation(deprecation))
        })
    }

    fn observe<T>(&self, read: impl FnOnce(&O) -> T) -> Result<T, HappyEyeballsError> {
        if !self.generation_is_current() {
            return Err(HappyEyeballsError::NetworkChanged);
        }
        let value = read(self.owner);
        if !self.generation_is_current() {
            return Err(HappyEyeballsError::NetworkChanged);
        }
        Ok(value)
    }
}

impl<O: DirectNetworkOwner> DirectRoutePolicy for SnapshotRoute<'_, O> {
    fn network_is_current(&mut self) -> bool {
        self.generation_is_current()
            && self.owner.network_is_current()
            && self.generation_is_current()
    }

    fn permits_endpoint(
        &mut self,
        origin: &Url,
        endpoint: SocketAddr,
        transport: DirectTransport,
    ) -> bool {
        self.generation_is_current()
            && self.owner.permits_endpoint(origin, endpoint, transport)
            && self.generation_is_current()
    }

    fn prefer_ipv6(&self) -> bool {
        self.observe(DirectRoutePolicy::prefer_ipv6).unwrap_or(true)
    }

    fn selected_source(
        &self,
        endpoint: SocketAddr,
        transport: DirectTransport,
    ) -> Option<SelectedSource> {
        self.checked_selected_source(endpoint, transport, Instant::elapsed)
            .ok()
            .flatten()
    }

    fn ipv4_route_available(&self, address: Ipv4Addr) -> bool {
        self.observe(|owner| owner.ipv4_route_available(address))
            .unwrap_or(false)
    }

    fn nat64_prefix(&self) -> Option<Nat64Prefix> {
        self.observe(DirectRoutePolicy::nat64_prefix).ok().flatten()
    }

    fn discover_nat64(&self) -> bool {
        self.observe(DirectRoutePolicy::discover_nat64)
            .unwrap_or(false)
    }
}

impl Client {
    /// Use Happy Eyeballs with the resolver and admission policy captured
    /// together from a single caller-owned network generation.
    pub fn get_happy_eyeballs_on_snapshot<O: DirectNetworkOwner>(
        &self,
        url: &str,
        headers: &[(&str, &str)],
        snapshot: &mut DirectNetworkSnapshot<'_, O>,
        timeout: Duration,
    ) -> Result<DirectResponse, HappyEyeballsError> {
        self.get_happy_eyeballs(
            url,
            headers,
            snapshot.resolver.clone(),
            &mut snapshot.route,
            timeout,
        )
    }

    /// Use the same generation's resolver, admission and socket provider for
    /// every DNS query and destination attempt. A retired or absent provider
    /// never falls back to runtime socket creation.
    pub fn get_happy_eyeballs_on_owned_sockets<O: DirectNetworkOwner>(
        &self,
        url: &str,
        headers: &[(&str, &str)],
        snapshot: &mut DirectNetworkSnapshot<'_, O>,
        timeout: Duration,
    ) -> Result<DirectResponse, HappyEyeballsError> {
        let provider = snapshot
            .route
            .observe(|owner| owner.sockets_for_generation(snapshot.route.generation))?
            .ok_or(HappyEyeballsError::NoConnection)?;
        self.get_happy_eyeballs_via(
            url,
            headers,
            snapshot.resolver.clone(),
            &mut snapshot.route,
            timeout,
            SocketRoute::Owner(provider),
        )
        .map(|(response, _)| response)
    }
}

#[cfg(test)]
mod tests {
    use core::cell::Cell;
    use core::net::Ipv4Addr;
    use core::num::NonZeroU64;

    use super::*;
    use crate::dns::{DohResolver, DoqResolver};
    use crate::happy_eyeballs::address_row_mapping::{
        AddressLifetimes, AddressRowState, Ipv6AddressRow, LinuxIpv6AddressFlags, OwnerAddressRead,
    };

    const ENDPOINT: SocketAddr =
        SocketAddr::V4(core::net::SocketAddrV4::new(Ipv4Addr::LOCALHOST, 8443));

    #[derive(Clone, Copy, Eq, PartialEq)]
    enum ReplaceOn {
        Never,
        Resolver,
        Source,
        Deprecation,
        Admission,
    }

    struct Owner<'a> {
        active: &'a Cell<Option<u64>>,
        calls: Cell<usize>,
        resolver: Option<Shared<EncryptedResolver>>,
        prefer_ipv6: bool,
        endpoint: SocketAddr,
        source: Option<SelectedSource>,
        deprecation: Cell<Option<SourceDeprecationObservation<u64>>>,
        replace_on: ReplaceOn,
    }

    impl<'a> Owner<'a> {
        fn new(active: &'a Cell<Option<u64>>) -> Self {
            let resolver = DoqResolver::new("localhost", ENDPOINT).unwrap();
            Self {
                active,
                calls: Cell::new(0),
                resolver: Some(Shared::new(EncryptedResolver::Quic(resolver))),
                prefer_ipv6: false,
                endpoint: ENDPOINT,
                source: SelectedSource::new(Ipv4Addr::LOCALHOST.into(), 8, false),
                deprecation: Cell::new(None),
                replace_on: ReplaceOn::Never,
            }
        }

        fn replace_on(&self, operation: ReplaceOn) {
            if self.replace_on == operation {
                self.active.set(Some(2));
            }
        }
    }

    impl DirectRoutePolicy for Owner<'_> {
        fn network_is_current(&mut self) -> bool {
            self.active.get().is_some()
        }

        fn permits_endpoint(
            &mut self,
            origin: &Url,
            endpoint: SocketAddr,
            transport: DirectTransport,
        ) -> bool {
            self.replace_on(ReplaceOn::Admission);
            origin.host == "localhost" && endpoint == ENDPOINT && transport == DirectTransport::Quic
        }

        fn prefer_ipv6(&self) -> bool {
            self.prefer_ipv6
        }

        fn selected_source(
            &self,
            endpoint: SocketAddr,
            transport: DirectTransport,
        ) -> Option<SelectedSource> {
            self.replace_on(ReplaceOn::Source);
            if endpoint == self.endpoint && transport == DirectTransport::Quic {
                self.source
            } else {
                None
            }
        }

        fn ipv4_route_available(&self, address: Ipv4Addr) -> bool {
            address.is_loopback()
        }

        fn nat64_prefix(&self) -> Option<Nat64Prefix> {
            None
        }
    }

    impl DirectNetworkOwner for Owner<'_> {
        type Generation = u64;

        fn active_generation(&self) -> Option<Self::Generation> {
            self.active.get()
        }

        fn source_deprecation_for_generation(
            &self,
            _generation: Self::Generation,
            _endpoint: SocketAddr,
            _transport: DirectTransport,
        ) -> Option<SourceDeprecationObservation<Self::Generation>> {
            self.replace_on(ReplaceOn::Deprecation);
            self.deprecation.get()
        }

        fn resolver_for_generation(
            &self,
            generation: Self::Generation,
        ) -> Option<Shared<EncryptedResolver>> {
            self.calls.set(self.calls.get() + 1);
            if self.active.get() != Some(generation) {
                return None;
            }
            self.replace_on(ReplaceOn::Resolver);
            self.resolver.clone()
        }
    }

    #[test]
    fn source_deprecation_uses_only_the_current_matching_address_observation() {
        let generation = Cell::new(Some(1));
        let mut owner = Owner::new(&generation);
        let interface = NonZeroU64::new(4).unwrap();
        let selected = SelectedSource::new("2001:db8::1".parse().unwrap(), 64, false)
            .unwrap()
            .with_owner_interface(interface);
        let endpoint = "[2001:db8::10]:8443".parse().unwrap();
        owner.endpoint = endpoint;
        owner.source = Some(selected);
        let snapshot = DirectNetworkSnapshot::capture(&mut owner).unwrap();
        let unknown = Ok(Some(selected.with_deprecation(SourceDeprecation::Unknown)));
        let matched = OwnerAddressRead {
            generation: 1,
            endpoint,
            transport: DirectTransport::Quic,
            source: selected.identity().unwrap(),
            sampled_at: Instant::now(),
            owner_freshness: Duration::from_millis(20),
        }
        .deprecation_observation(Ipv6AddressRow {
            generation: 1,
            address: "2001:db8::1".parse().unwrap(),
            prefix_len: 64,
            owner_interface: interface,
            state: AddressRowState::Linux(LinuxIpv6AddressFlags {
                deprecated: true,
                ..LinuxIpv6AddressFlags::default()
            }),
            lifetimes: Some(AddressLifetimes {
                preferred_seconds: 0,
                valid_seconds: 2,
            }),
        })
        .unwrap();
        assert_eq!(matched.valid_for, Duration::from_millis(20));
        let read = |age| {
            snapshot
                .route
                .checked_selected_source(endpoint, DirectTransport::Quic, |_| {
                    Duration::from_millis(age)
                })
        };
        assert_eq!(read(0), unknown);
        snapshot.route.owner.deprecation.set(Some(matched));
        assert_eq!(
            read(19),
            Ok(Some(selected.with_deprecation(SourceDeprecation::Deprecated)))
        );
        assert_eq!(read(20), unknown);

        let other_source = SelectedSource::new("2001:db8::2".parse().unwrap(), 64, false)
            .unwrap()
            .with_owner_interface(interface);
        let other_interface = selected.with_owner_interface(NonZeroU64::new(5).unwrap());
        for mismatched in [
            SourceDeprecationObservation {
                generation: 2,
                ..matched
            },
            SourceDeprecationObservation {
                transport: DirectTransport::Tcp,
                ..matched
            },
            SourceDeprecationObservation {
                endpoint: SocketAddr::new(endpoint.ip(), 443),
                ..matched
            },
            SourceDeprecationObservation {
                source: other_source.identity().unwrap(),
                ..matched
            },
            SourceDeprecationObservation {
                source: other_interface.identity().unwrap(),
                ..matched
            },
        ] {
            snapshot.route.owner.deprecation.set(Some(mismatched));
            assert_eq!(read(0), unknown);
        }

        snapshot.route.owner.deprecation.set(Some(matched));
        snapshot.route.owner.replace_on = ReplaceOn::Deprecation;
        assert_eq!(
            snapshot.route.checked_selected_source(endpoint, DirectTransport::Quic, |_| {
                Duration::ZERO
            }),
            Err(HappyEyeballsError::NetworkChanged)
        );
        assert_eq!(generation.get(), Some(2));
    }

    #[test]
    fn refreshed_source_sample_keeps_route_identity_and_drops_expired_replacements() {
        let changes = DirectNetworkChanges::default();
        let generation = Cell::new(Some(1));
        let clock = Cell::new(Duration::ZERO);
        let lifetime = Duration::from_millis(20);
        let interface = NonZeroU64::new(4).unwrap();
        let endpoint = "[2001:db8::10]:8443".parse().unwrap();
        let source = |address: &str| {
            SelectedSource::new(address.parse().unwrap(), 64, false)
                .unwrap()
                .with_owner_interface(interface)
        };
        let original_source = source("2001:db8::1");
        let replacement_source = source("2001:db8::2");
        let initial = SourceDeprecationObservation {
            generation: 1,
            endpoint,
            transport: DirectTransport::Quic,
            source: original_source.identity().unwrap(),
            deprecation: SourceDeprecation::Deprecated,
            observed_at: Instant::now(),
            valid_for: lifetime,
        };
        let observe = |selected, sample: SourceDeprecationObservation<u64>| {
            changes
                .observe(|| {
                    let mut owner = Owner::new(&generation);
                    owner.endpoint = endpoint;
                    owner.source = Some(selected);
                    owner.deprecation.set(Some(sample));
                    Ok(owner)
                })
                .unwrap()
        };
        let read = |snapshot: &DirectNetworkSnapshot<'_, Owner<'_>>,
                    sample: SourceDeprecationObservation<u64>,
                    sampled_at| {
            snapshot
                .route
                .checked_selected_source(endpoint, DirectTransport::Quic, |observed_at| {
                    assert_eq!(observed_at, sample.observed_at);
                    clock.get() - sampled_at
                })
        };

        let mut observed = observe(original_source, initial);
        let original = observed.snapshot().unwrap();
        assert_eq!(original.generation(), 1);
        assert_eq!(
            read(&original, initial, Duration::ZERO),
            Ok(Some(original_source.with_deprecation(SourceDeprecation::Deprecated)))
        );

        clock.set(lifetime);
        let mut relayed = observe(original_source, initial);
        let relayed = relayed.snapshot().unwrap();
        assert_eq!(relayed.generation(), original.generation());
        assert_eq!(
            read(&relayed, initial, Duration::ZERO),
            Ok(Some(original_source.with_deprecation(SourceDeprecation::Unknown)))
        );

        changes.invalidate();
        let refreshed = SourceDeprecationObservation {
            observed_at: Instant::now(),
            ..initial
        };
        let mut observed = observe(original_source, refreshed);
        let current = observed.snapshot().unwrap();
        assert_eq!(current.generation(), original.generation());
        assert_eq!(
            read(&current, refreshed, lifetime),
            Ok(Some(original_source.with_deprecation(SourceDeprecation::Deprecated)))
        );
        assert_eq!(
            read(&original, initial, Duration::ZERO),
            Err(HappyEyeballsError::NetworkChanged)
        );

        generation.set(Some(2));
        let replacement = SourceDeprecationObservation {
            generation: 2,
            source: replacement_source.identity().unwrap(),
            observed_at: Instant::now(),
            ..initial
        };
        let mut observed = observe(replacement_source, replacement);
        let replacement_view = observed.snapshot().unwrap();
        clock.set(lifetime + lifetime);
        assert_eq!(replacement_view.generation(), 2);
        assert_eq!(
            read(&current, refreshed, lifetime),
            Err(HappyEyeballsError::NetworkChanged)
        );
        assert_eq!(
            read(&replacement_view, replacement, lifetime),
            Ok(Some(replacement_source.with_deprecation(SourceDeprecation::Unknown)))
        );
    }

    #[test]
    fn platform_change_invalidates_snapshot_and_requires_fresh_observation() {
        let changes = DirectNetworkChanges::default();
        let generation = Cell::new(Some(1));
        let mut observed = changes.observe(|| Ok(Owner::new(&generation))).unwrap();
        {
            let mut snapshot = observed.snapshot().unwrap();
            assert_eq!(
                snapshot.selected_source(ENDPOINT, DirectTransport::Quic),
                Ok(snapshot.route.owner.source)
            );

            changes.invalidate();
            assert_eq!(generation.get(), Some(1));
            assert!(matches!(
                Client::new().get_happy_eyeballs_on_snapshot(
                    "https://localhost/",
                    &[],
                    &mut snapshot,
                    Duration::from_secs(1)
                ),
                Err(HappyEyeballsError::NetworkChanged)
            ));
            assert_eq!(
                snapshot.selected_source(ENDPOINT, DirectTransport::Quic),
                Err(HappyEyeballsError::NetworkChanged)
            );
        }
        assert!(matches!(
            observed.snapshot(),
            Err(HappyEyeballsError::NetworkChanged)
        ));

        generation.set(Some(2));
        let mut observed = changes.observe(|| Ok(Owner::new(&generation))).unwrap();
        let snapshot = observed.snapshot().unwrap();
        assert_eq!(snapshot.generation(), 2);
        assert!(
            snapshot
                .selected_source(ENDPOINT, DirectTransport::Quic)
                .unwrap()
                .is_some()
        );
    }

    #[test]
    fn platform_change_during_collection_discards_the_observation() {
        let changes = DirectNetworkChanges::default();
        let generation = Cell::new(Some(1));
        assert!(matches!(
            changes.observe(|| {
                let owner = Owner::new(&generation);
                changes.invalidate();
                Ok(owner)
            }),
            Err(HappyEyeballsError::NetworkChanged)
        ));
    }

    #[test]
    fn retired_platform_observation_source_cannot_be_reused() {
        let generation = Cell::new(Some(1));
        for changes in [
            DirectNetworkChanges::default(),
            DirectNetworkChanges {
                revision: AtomicUsize::new(usize::MAX),
            },
        ] {
            let mut observed = changes.observe(|| Ok(Owner::new(&generation))).unwrap();
            if observed.stamp.revision == usize::MAX {
                changes.invalidate();
            } else {
                changes.retire();
            }
            changes.invalidate();
            assert!(matches!(
                observed.snapshot(),
                Err(HappyEyeballsError::NetworkChanged)
            ));
            let collected = Cell::new(false);
            assert!(matches!(
                changes.observe(|| {
                    collected.set(true);
                    Ok(Owner::new(&generation))
                }),
                Err(HappyEyeballsError::NetworkChanged)
            ));
            assert!(!collected.get());
        }
    }

    #[test]
    fn snapshot_reads_one_owner_without_widening_admission() {
        let generation = Cell::new(Some(1));
        let mut owner = Owner::new(&generation);
        let source = owner.source;
        let mut snapshot = DirectNetworkSnapshot::capture(&mut owner).unwrap();
        assert_eq!(snapshot.generation(), 1);
        assert_eq!(
            snapshot.selected_source(ENDPOINT, DirectTransport::Quic),
            Ok(source)
        );
        assert_eq!(
            snapshot.selected_source(ENDPOINT, DirectTransport::Tcp),
            Ok(None)
        );
        let origin = Url::parse("https://localhost/").unwrap();
        assert!(
            snapshot
                .route
                .permits_endpoint(&origin, ENDPOINT, DirectTransport::Quic)
        );
        assert!(
            !snapshot
                .route
                .permits_endpoint(&origin, ENDPOINT, DirectTransport::Tcp)
        );
        assert_eq!(snapshot.route.owner.calls.get(), 1);
    }

    #[test]
    fn recapture_uses_the_replacement_resolver_and_family_preference() {
        let generation = Cell::new(Some(1));
        let mut owner = Owner::new(&generation);
        owner.prefer_ipv6 = true;
        {
            let mut snapshot = DirectNetworkSnapshot::capture(&mut owner).unwrap();
            assert_eq!(snapshot.generation(), 1);
            assert!(matches!(&*snapshot.resolver, EncryptedResolver::Quic(_)));
            assert!(snapshot.route.prefer_ipv6());

            generation.set(Some(2));
            assert!(!snapshot.route.network_is_current());
        }

        // Both resolver bootstraps are IPv4. The owner chooses the
        // destination-family wait independently of the resolver transport.
        let resolver = DohResolver::new("https://localhost:8443/dns-query", ENDPOINT).unwrap();
        owner.resolver = Some(Shared::new(EncryptedResolver::Https(resolver)));
        owner.prefer_ipv6 = false;

        let snapshot = DirectNetworkSnapshot::capture(&mut owner).unwrap();
        assert_eq!(snapshot.generation(), 2);
        assert!(matches!(&*snapshot.resolver, EncryptedResolver::Https(_)));
        assert!(!snapshot.route.prefer_ipv6());
        assert_eq!(snapshot.route.owner.calls.get(), 2);
    }

    #[test]
    fn snapshot_distinguishes_missing_source_resolver_and_network() {
        let generation = Cell::new(Some(1));
        let mut owner = Owner::new(&generation);
        owner.source = None;
        {
            let snapshot = DirectNetworkSnapshot::capture(&mut owner).unwrap();
            assert_eq!(
                snapshot.selected_source(ENDPOINT, DirectTransport::Quic),
                Ok(None)
            );
        }
        owner.resolver = None;
        assert!(matches!(
            DirectNetworkSnapshot::capture(&mut owner),
            Err(HappyEyeballsError::Discovery)
        ));
        generation.set(None);
        assert!(matches!(
            DirectNetworkSnapshot::capture(&mut owner),
            Err(HappyEyeballsError::NetworkChanged)
        ));
    }

    #[test]
    fn stale_snapshot_refuses_reads_and_dispatch_without_recapturing() {
        let generation = Cell::new(Some(1));
        let mut owner = Owner::new(&generation);
        let mut snapshot = DirectNetworkSnapshot::capture(&mut owner).unwrap();
        generation.set(Some(2));
        assert_eq!(
            snapshot.selected_source(ENDPOINT, DirectTransport::Quic),
            Err(HappyEyeballsError::NetworkChanged)
        );
        assert!(matches!(
            Client::new().get_happy_eyeballs_on_snapshot(
                "https://localhost/",
                &[],
                &mut snapshot,
                Duration::from_secs(1)
            ),
            Err(HappyEyeballsError::NetworkChanged)
        ));
        assert_eq!(snapshot.route.owner.calls.get(), 1);
    }

    #[test]
    fn snapshot_discards_results_if_generation_changes_during_callbacks() {
        let generation = Cell::new(Some(1));
        let mut owner = Owner::new(&generation);
        owner.replace_on = ReplaceOn::Resolver;
        assert!(matches!(
            DirectNetworkSnapshot::capture(&mut owner),
            Err(HappyEyeballsError::NetworkChanged)
        ));

        generation.set(Some(1));
        owner.replace_on = ReplaceOn::Source;
        {
            let snapshot = DirectNetworkSnapshot::capture(&mut owner).unwrap();
            assert_eq!(
                snapshot.selected_source(ENDPOINT, DirectTransport::Quic),
                Err(HappyEyeballsError::NetworkChanged)
            );
        }

        generation.set(Some(1));
        owner.replace_on = ReplaceOn::Admission;
        let mut snapshot = DirectNetworkSnapshot::capture(&mut owner).unwrap();
        let origin = Url::parse("https://localhost/").unwrap();
        assert!(
            !snapshot
                .route
                .permits_endpoint(&origin, ENDPOINT, DirectTransport::Quic)
        );
        assert!(!snapshot.route.network_is_current());
    }
}
