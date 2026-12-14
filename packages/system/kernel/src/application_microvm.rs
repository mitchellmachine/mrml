use crate::{
    IsolationApplicationBackend, IsolationApplicationSpec, IsolationBackendFailure,
    IsolationPlacement, IsolationUnavailableReason,
};
use core::sync::atomic::{AtomicU64, Ordering};

// Host-runtime incarnations, including concurrently retained launchers.
// These numbers cannot authenticate a task in another runtime.
static NEXT_APPLICATION_LAUNCH: AtomicU64 = AtomicU64::new(1);

pub trait ApplicationMicrovmFactory {
    type Guest;
    type Error;

    fn prepare(
        &mut self,
        spec: IsolationApplicationSpec,
    ) -> Result<Self::Guest, (IsolationUnavailableReason, Self::Error)>;

    fn destroy(&mut self, guest: &mut Self::Guest) -> Result<(), Self::Error>;
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AdmittedApplicationGuestError {
    BindingMismatch,
    AlreadyConsumed,
}

/// Transfers one already constructed backend guest into the common application
/// lifecycle. Transfer revalidates the complete immutable application route and
/// consumes the guest at most once.
pub struct AdmittedApplicationGuestFactory<Guest> {
    expected: IsolationApplicationSpec,
    guest: Option<Guest>,
}

impl<Guest> AdmittedApplicationGuestFactory<Guest> {
    pub const fn new(expected: IsolationApplicationSpec, guest: Guest) -> Self {
        Self {
            expected,
            guest: Some(guest),
        }
    }
}

impl<Guest> ApplicationMicrovmFactory for AdmittedApplicationGuestFactory<Guest> {
    type Guest = Guest;
    type Error = AdmittedApplicationGuestError;

    fn prepare(
        &mut self,
        spec: IsolationApplicationSpec,
    ) -> Result<Self::Guest, (IsolationUnavailableReason, Self::Error)> {
        if spec != self.expected {
            return Err((
                IsolationUnavailableReason::InterfaceTransport,
                AdmittedApplicationGuestError::BindingMismatch,
            ));
        }
        self.guest.take().ok_or((
            IsolationUnavailableReason::VmmResource,
            AdmittedApplicationGuestError::AlreadyConsumed,
        ))
    }

    fn destroy(&mut self, _guest: &mut Self::Guest) -> Result<(), Self::Error> {
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ApplicationMicrovmEndpoint {
    launch_generation: u64,
    spec: IsolationApplicationSpec,
}

impl ApplicationMicrovmEndpoint {
    pub const fn launch_generation(self) -> u64 {
        self.launch_generation
    }

    pub const fn spec(self) -> IsolationApplicationSpec {
        self.spec
    }
}

/// The backend has destroyed and dropped this exact host-side guest.
/// This receipt conveys no guest task or mapping authority.
pub struct RetiredApplicationMicrovm(ApplicationMicrovmEndpoint);

impl RetiredApplicationMicrovm {
    pub const fn endpoint(&self) -> ApplicationMicrovmEndpoint {
        self.0
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ApplicationMicrovmError<E> {
    AlreadyRunning,
    WrongEndpoint,
    GenerationExhausted,
    AdmissionMismatch,
    Backend(E),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ApplicationMicrovmAccessError {
    WrongEndpoint,
    Retiring,
}

/// Owns one backend-prepared application microVM until confirmed destruction.
/// Failed destruction retains the guest and its exact generational endpoint for
/// retry; neither construction nor teardown attempts native-process fallback.
pub struct PreparedMicrovmApplicationBackend<Factory: ApplicationMicrovmFactory> {
    factory: Factory,
    active: Option<(ApplicationMicrovmEndpoint, Factory::Guest)>,
    retiring: bool,
}

impl<Factory: ApplicationMicrovmFactory> PreparedMicrovmApplicationBackend<Factory> {
    pub const fn new(factory: Factory) -> Self {
        Self {
            factory,
            active: None,
            retiring: false,
        }
    }

    pub const fn factory(&self) -> &Factory {
        &self.factory
    }

    pub fn retire_guest(
        &mut self,
        endpoint: &ApplicationMicrovmEndpoint,
    ) -> Result<RetiredApplicationMicrovm, ApplicationMicrovmError<Factory::Error>> {
        self.revoke(endpoint)?;
        Ok(RetiredApplicationMicrovm(*endpoint))
    }

    pub fn factory_mut(&mut self) -> &mut Factory {
        &mut self.factory
    }

    /// Observes the retained endpoint, including while failed cleanup keeps it
    /// retiring. Presence is not permission to access or reuse the guest.
    pub fn active(&self) -> Option<ApplicationMicrovmEndpoint> {
        self.active.as_ref().map(|(endpoint, _)| *endpoint)
    }

    pub fn active_guest(
        &self,
        endpoint: ApplicationMicrovmEndpoint,
    ) -> Result<&Factory::Guest, ApplicationMicrovmAccessError> {
        match self.active.as_ref() {
            Some((active, _)) if *active == endpoint && self.retiring => {
                Err(ApplicationMicrovmAccessError::Retiring)
            }
            Some((active, guest)) if *active == endpoint => Ok(guest),
            _ => Err(ApplicationMicrovmAccessError::WrongEndpoint),
        }
    }

    pub fn active_guest_mut(
        &mut self,
        endpoint: ApplicationMicrovmEndpoint,
    ) -> Result<&mut Factory::Guest, ApplicationMicrovmAccessError> {
        match self.active.as_mut() {
            Some((active, _)) if *active == endpoint && self.retiring => {
                Err(ApplicationMicrovmAccessError::Retiring)
            }
            Some((active, guest)) if *active == endpoint => Ok(guest),
            _ => Err(ApplicationMicrovmAccessError::WrongEndpoint),
        }
    }
}

impl<Factory: ApplicationMicrovmFactory> IsolationApplicationBackend
    for PreparedMicrovmApplicationBackend<Factory>
{
    type Endpoint = ApplicationMicrovmEndpoint;
    type Error = ApplicationMicrovmError<Factory::Error>;

    #[cfg(not(target_os = "uefi"))]
    fn launch_native_process(
        &mut self,
        _spec: IsolationApplicationSpec,
    ) -> Result<Self::Endpoint, IsolationBackendFailure<Self::Error>> {
        Err(IsolationBackendFailure::new(
            IsolationUnavailableReason::NativeProcessResource,
            ApplicationMicrovmError::AdmissionMismatch,
        ))
    }

    fn launch_microvm_application(
        &mut self,
        spec: IsolationApplicationSpec,
    ) -> Result<Self::Endpoint, IsolationBackendFailure<Self::Error>> {
        if spec.placement() != IsolationPlacement::Microvm {
            return Err(IsolationBackendFailure::new(
                IsolationUnavailableReason::InterfaceTransport,
                ApplicationMicrovmError::AdmissionMismatch,
            ));
        }
        if self.active.is_some() {
            return Err(IsolationBackendFailure::new(
                IsolationUnavailableReason::VmmResource,
                ApplicationMicrovmError::AlreadyRunning,
            ));
        }
        let launch_generation = NEXT_APPLICATION_LAUNCH
            .try_update(Ordering::Relaxed, Ordering::Relaxed, |next| next.checked_add(1))
            .map_err(|_| IsolationBackendFailure::new(
                IsolationUnavailableReason::VmmResource, ApplicationMicrovmError::GenerationExhausted,
            ))?;
        let guest = self.factory.prepare(spec).map_err(|(reason, error)| {
            IsolationBackendFailure::new(reason, ApplicationMicrovmError::Backend(error))
        })?;
        let endpoint = ApplicationMicrovmEndpoint {
            launch_generation,
            spec,
        };
        self.active = Some((endpoint, guest));
        self.retiring = false;
        Ok(endpoint)
    }

    fn revoke(&mut self, endpoint: &Self::Endpoint) -> Result<(), Self::Error> {
        let (active, guest) = self
            .active
            .as_mut()
            .ok_or(ApplicationMicrovmError::WrongEndpoint)?;
        if active != endpoint {
            return Err(ApplicationMicrovmError::WrongEndpoint);
        }
        self.retiring = true;
        self.factory
            .destroy(guest)
            .map_err(ApplicationMicrovmError::Backend)?;
        self.active = None;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        IsolationAdmissionTable, IsolationApplicationRouteError, IsolationMode, ObjectId,
        RoutedIsolationApplication, route_isolation_application,
    };

    #[derive(Clone, Copy, Debug, Eq, PartialEq)]
    enum FactoryError {
        Prepare,
        Destroy,
    }

    #[derive(Default)]
    struct Factory {
        prepare_calls: usize,
        destroy_calls: usize,
        fail_prepare: bool,
        fail_destroy: bool,
        last_destroyed_guest: Option<u64>,
    }

    impl ApplicationMicrovmFactory for Factory {
        type Guest = u64;
        type Error = FactoryError;

        fn prepare(
            &mut self,
            spec: IsolationApplicationSpec,
        ) -> Result<Self::Guest, (IsolationUnavailableReason, Self::Error)> {
            self.prepare_calls += 1;
            if self.fail_prepare {
                Err((
                    IsolationUnavailableReason::VmmResource,
                    FactoryError::Prepare,
                ))
            } else {
                Ok(spec.application_generation())
            }
        }

        fn destroy(&mut self, guest: &mut Self::Guest) -> Result<(), Self::Error> {
            self.destroy_calls += 1;
            self.last_destroyed_guest = Some(*guest);
            if self.fail_destroy {
                Err(FactoryError::Destroy)
            } else {
                Ok(())
            }
        }
    }

    fn spec(generation: u64) -> IsolationApplicationSpec {
        IsolationApplicationSpec::new(
            ObjectId(0xa1),
            ObjectId(0x4d52_4d4c_4755_49),
            generation,
            [0x84; 64],
            14,
            9,
            IsolationPlacement::Microvm,
        )
        .unwrap()
    }

    // Models only the by-value result of a hosted owner after route retirement.
    // The success token comes from the existing backend; it is not native proof.
    struct HostedFinishOwner {
        launcher: PreparedMicrovmApplicationBackend<Factory>,
        route: RoutedIsolationApplication<ApplicationMicrovmEndpoint>,
        admission: IsolationAdmissionTable<1>,
    }

    impl HostedFinishOwner {
        fn new(fail_destroy: bool) -> Self {
            let mut launcher = PreparedMicrovmApplicationBackend::new(Factory {
                fail_destroy,
                ..Factory::default()
            });
            let mut admission =
                IsolationAdmissionTable::<1>::new(IsolationMode::TotalMicrovm, 14, 9).unwrap();
            let route = route_isolation_application(&mut admission, &mut launcher, spec(3)).unwrap();
            Self {
                launcher,
                route,
                admission,
            }
        }

        fn finish_retired_route(
            mut self,
        ) -> Result<RetiredApplicationMicrovm, (Self, ApplicationMicrovmError<FactoryError>)> {
            assert!(!self.route.is_live_in(&self.admission));
            let endpoint = *self.route.endpoint();
            match self.launcher.retire_guest(&endpoint) {
                Ok(retired) => Ok(retired),
                Err(error) => Err((self, error)),
            }
        }
    }

    // Owns the same hosted launcher, route and admission after the route has
    // closed. This is a logical phase boundary, not a native projection owner.
    struct HostedRouteClosedOwner(HostedFinishOwner);

    struct HostedLogicalGuestRetired(RetiredApplicationMicrovm);

    impl HostedFinishOwner {
        fn close_route(mut self) -> HostedRouteClosedOwner {
            self.route.retire_in(&mut self.admission).unwrap();
            HostedRouteClosedOwner(self)
        }
    }

    impl HostedRouteClosedOwner {
        fn finish(
            self,
        ) -> Result<
            HostedLogicalGuestRetired,
            (Self, ApplicationMicrovmError<FactoryError>),
        > {
            self.0
                .finish_retired_route()
                .map(HostedLogicalGuestRetired)
                .map_err(|(owner, error)| (Self(owner), error))
        }
    }

    #[test]
    fn route_closed_owners_keep_custody_through_interleaved_host_cleanup() {
        let first = HostedFinishOwner::new(true).close_route();
        let sibling = HostedFinishOwner::new(false).close_route();
        let first_endpoint = *first.0.route.endpoint();
        let sibling_endpoint = *sibling.0.route.endpoint();
        assert_ne!(first_endpoint, sibling_endpoint);
        assert_eq!(first.0.launcher.active(), Some(first_endpoint));
        assert_eq!(first.0.launcher.factory().destroy_calls, 0);
        assert!(!first.0.route.is_live_in(&first.0.admission));
        assert!(!sibling.0.route.is_live_in(&sibling.0.admission));

        let Ok(sibling_retired) = sibling.finish() else {
            panic!("sibling hosted cleanup must finish");
        };
        assert_eq!(sibling_retired.0.endpoint(), sibling_endpoint);
        assert_eq!(first.0.launcher.active(), Some(first_endpoint));
        assert_eq!(first.0.launcher.factory().destroy_calls, 0);

        let Err((mut first, error)) = first.finish() else {
            panic!("ordinary hosted refusal must return the same owner");
        };
        assert_eq!(error, ApplicationMicrovmError::Backend(FactoryError::Destroy));
        assert_eq!(*first.0.route.endpoint(), first_endpoint);
        assert_eq!(first.0.launcher.active(), Some(first_endpoint));
        assert_eq!(
            first.0.launcher.active_guest(first_endpoint),
            Err(ApplicationMicrovmAccessError::Retiring)
        );
        assert_eq!(first.0.launcher.factory().destroy_calls, 1);

        // Reading the retained state between the sibling's completion and
        // this owner's retry cannot close it or turn it into release evidence.
        assert_eq!(first.0.launcher.active(), Some(first_endpoint));
        assert_eq!(first.0.launcher.factory().destroy_calls, 1);
        first.0.launcher.factory_mut().fail_destroy = false;
        let Ok(first_retired) = first.finish() else {
            panic!("only the returned owner can finish its hosted retry");
        };
        assert_eq!(first_retired.0.endpoint(), first_endpoint);
    }

    #[test]
    fn owned_host_finish_returns_the_exact_success_endpoint() {
        let mut owner = HostedFinishOwner::new(false);
        let endpoint = *owner.route.endpoint();
        assert!(owner.route.is_live_in(&owner.admission));
        owner.route.retire_in(&mut owner.admission).unwrap();
        let Ok(retired) = owner.finish_retired_route() else {
            panic!("ordinary hosted cleanup must complete");
        };
        assert_eq!(retired.endpoint(), endpoint);
    }

    #[test]
    fn owned_host_finish_returns_the_original_owner_for_retry() {
        let mut owner = HostedFinishOwner::new(true);
        let endpoint = *owner.route.endpoint();
        *owner.launcher.active_guest_mut(endpoint).unwrap() = 44;
        owner.route.retire_in(&mut owner.admission).unwrap();
        let Err((mut owner, error)) = owner.finish_retired_route() else {
            panic!("hosted cleanup refusal must retain its owner");
        };
        assert_eq!(error, ApplicationMicrovmError::Backend(FactoryError::Destroy));
        assert_eq!(*owner.route.endpoint(), endpoint);
        assert!(!owner.route.is_live_in(&owner.admission));
        assert_eq!(owner.launcher.active(), Some(endpoint));
        assert_eq!(
            owner.launcher.active_guest(endpoint),
            Err(ApplicationMicrovmAccessError::Retiring)
        );
        assert_eq!(owner.launcher.factory().destroy_calls, 1);
        owner.launcher.factory_mut().fail_destroy = false;
        let Ok(retired) = owner.finish_retired_route() else {
            panic!("the returned owner must complete its own hosted retry");
        };
        assert_eq!(retired.endpoint(), endpoint);
    }

    #[test]
    fn microvm_owner_retains_exact_route_and_guest_until_destroyed() {
        let expected = spec(3);
        let mut backend = PreparedMicrovmApplicationBackend::new(Factory::default());
        let mut admission =
            IsolationAdmissionTable::<1>::new(IsolationMode::TotalMicrovm, 14, 9).unwrap();
        let routed = route_isolation_application(&mut admission, &mut backend, expected).unwrap();
        let endpoint = *routed.endpoint();
        assert_ne!(endpoint.launch_generation(), 0);
        assert_eq!(endpoint.spec(), expected);
        assert_eq!(backend.active_guest(endpoint), Ok(&3));
        *backend.active_guest_mut(endpoint).unwrap() = 4;
        assert_eq!(backend.active_guest(endpoint), Ok(&4));
        assert!(admission.total_microvm_report().satisfied());
        backend.revoke(&endpoint).unwrap();
        assert_eq!(backend.active(), None);
        assert_eq!(backend.factory().destroy_calls, 1);
    }

    #[test]
    fn failed_prepare_is_unavailable_and_never_attempts_native() {
        let mut backend = PreparedMicrovmApplicationBackend::new(Factory {
            fail_prepare: true,
            ..Factory::default()
        });
        let mut admission =
            IsolationAdmissionTable::<1>::new(IsolationMode::TotalMicrovm, 14, 9).unwrap();
        assert!(matches!(
            route_isolation_application(&mut admission, &mut backend, spec(3)),
            Err(IsolationApplicationRouteError::Backend {
                reason: IsolationUnavailableReason::VmmResource,
                error: ApplicationMicrovmError::Backend(FactoryError::Prepare),
            })
        ));
        assert_eq!(backend.factory().prepare_calls, 1);
        assert_eq!(backend.active(), None);
        assert_eq!(admission.total_microvm_report().native_fallback, 0);
        assert!(admission.total_microvm_report().satisfied());
    }

    #[test]
    fn failed_destroy_retains_exact_guest_and_endpoint_for_retry() {
        let expected = spec(3);
        let mut backend = PreparedMicrovmApplicationBackend::new(Factory {
            fail_destroy: true,
            ..Factory::default()
        });
        let mut admission =
            IsolationAdmissionTable::<1>::new(IsolationMode::TotalMicrovm, 14, 9).unwrap();
        let routed = route_isolation_application(&mut admission, &mut backend, expected).unwrap();
        let endpoint = *routed.endpoint();
        assert!(matches!(
            backend.retire_guest(&endpoint),
            Err(ApplicationMicrovmError::Backend(FactoryError::Destroy))
        ));
        assert_eq!(backend.active(), Some(endpoint));
        assert_eq!(backend.active_guest(endpoint), Err(ApplicationMicrovmAccessError::Retiring));
        assert_eq!(backend.active_guest_mut(endpoint), Err(ApplicationMicrovmAccessError::Retiring));
        backend.factory_mut().fail_destroy = false;
        backend.revoke(&endpoint).unwrap();
        assert_eq!(backend.active(), None);
        assert_eq!(backend.factory().destroy_calls, 2);
    }

    #[test]
    fn repeated_hosted_reads_do_not_advance_selection_or_cleanup() {
        let selected = spec(3);
        let mut unavailable = PreparedMicrovmApplicationBackend::new(Factory {
            fail_prepare: true,
            ..Factory::default()
        });
        let mut unavailable_admission =
            IsolationAdmissionTable::<1>::new(IsolationMode::TotalMicrovm, 14, 9).unwrap();
        assert!(matches!(
            route_isolation_application(&mut unavailable_admission, &mut unavailable, selected),
            Err(IsolationApplicationRouteError::Backend {
                reason: IsolationUnavailableReason::VmmResource,
                error: ApplicationMicrovmError::Backend(FactoryError::Prepare),
            })
        ));
        for _ in 0..2 {
            assert_eq!(unavailable.active(), None);
            assert_eq!(unavailable.factory().prepare_calls, 1);
            assert_eq!(unavailable.factory().destroy_calls, 0);
        }

        let mut retained = PreparedMicrovmApplicationBackend::new(Factory {
            fail_destroy: true,
            ..Factory::default()
        });
        let mut admission =
            IsolationAdmissionTable::<1>::new(IsolationMode::TotalMicrovm, 14, 9).unwrap();
        let route = route_isolation_application(&mut admission, &mut retained, selected).unwrap();
        let endpoint = *route.endpoint();
        assert_eq!(retained.active_guest(endpoint), Ok(&3));
        route.retire_in(&mut admission).unwrap();
        assert!(matches!(
            retained.retire_guest(&endpoint),
            Err(ApplicationMicrovmError::Backend(FactoryError::Destroy))
        ));
        for _ in 0..2 {
            assert_eq!(retained.active(), Some(endpoint));
            assert_eq!(
                retained.active_guest(endpoint),
                Err(ApplicationMicrovmAccessError::Retiring)
            );
            assert_eq!(retained.factory().destroy_calls, 1);
        }
        retained.factory_mut().fail_destroy = false;
        assert_eq!(retained.retire_guest(&endpoint).unwrap().endpoint(), endpoint);
        assert_eq!(retained.active(), None);
        assert_eq!(retained.factory().destroy_calls, 2);
    }

    #[test]
    fn independent_launchers_keep_equal_release_routes_separate_through_replacement() {
        let spec = spec(3);
        let mut first = PreparedMicrovmApplicationBackend::new(Factory::default());
        let mut sibling = PreparedMicrovmApplicationBackend::new(Factory::default());
        let a = first.launch_microvm_application(spec).unwrap();
        let b = sibling.launch_microvm_application(spec).unwrap();
        assert_ne!(a, b);
        assert_eq!(first.active_guest(b), Err(ApplicationMicrovmAccessError::WrongEndpoint));
        assert_eq!(sibling.revoke(&a), Err(ApplicationMicrovmError::WrongEndpoint));
        first.revoke(&a).unwrap();
        let replacement = first.launch_microvm_application(spec).unwrap();
        assert_ne!(replacement, a);
        assert_eq!(first.active_guest_mut(a), Err(ApplicationMicrovmAccessError::WrongEndpoint));
        assert_eq!(first.active_guest(replacement), Ok(&3));
        assert_eq!(sibling.active_guest(b), Ok(&3));
    }

    #[test]
    fn separate_hosted_launches_keep_active_readback_and_retirement_instance_local() {
        let selected = spec(3);
        let mut first = PreparedMicrovmApplicationBackend::new(Factory::default());
        let mut sibling = PreparedMicrovmApplicationBackend::new(Factory::default());
        let mut first_admission =
            IsolationAdmissionTable::<1>::new(IsolationMode::TotalMicrovm, 14, 9).unwrap();
        let mut sibling_admission =
            IsolationAdmissionTable::<1>::new(IsolationMode::TotalMicrovm, 14, 9).unwrap();
        let first_route =
            route_isolation_application(&mut first_admission, &mut first, selected).unwrap();
        let sibling_route =
            route_isolation_application(&mut sibling_admission, &mut sibling, selected).unwrap();
        let first_endpoint = *first_route.endpoint();
        let sibling_endpoint = *sibling_route.endpoint();

        assert_ne!(first_endpoint, sibling_endpoint);
        assert_eq!(first.active(), Some(first_endpoint));
        assert_eq!(sibling.active(), Some(sibling_endpoint));
        assert!(first_route.is_live_in(&first_admission));
        assert!(sibling_route.is_live_in(&sibling_admission));

        first_route.retire_in(&mut first_admission).unwrap();
        assert!(!first_route.is_live_in(&first_admission));
        assert_eq!(first.active(), Some(first_endpoint));
        assert_eq!(sibling.active(), Some(sibling_endpoint));
        let first_retired = first.retire_guest(&first_endpoint).unwrap();
        assert_eq!(first_retired.endpoint(), first_endpoint);
        assert_eq!(first.active(), None);
        assert_eq!(first.factory().destroy_calls, 1);
        assert!(sibling_route.is_live_in(&sibling_admission));

        sibling_route.retire_in(&mut sibling_admission).unwrap();
        let sibling_retired = sibling.retire_guest(&sibling_endpoint).unwrap();
        assert_eq!(sibling_retired.endpoint(), sibling_endpoint);
        assert_eq!(sibling.active(), None);
        assert_eq!(sibling.factory().destroy_calls, 1);
    }

    #[test]
    fn independent_owners_keep_failed_cleanup_local_in_both_release_orders() {
        for sibling_first in [true, false] {
            let selected = spec(3);
            let mut first = PreparedMicrovmApplicationBackend::new(Factory {
                fail_destroy: true,
                ..Factory::default()
            });
            let mut sibling = PreparedMicrovmApplicationBackend::new(Factory::default());
            let mut first_admission =
                IsolationAdmissionTable::<1>::new(IsolationMode::TotalMicrovm, 14, 9).unwrap();
            let mut sibling_admission =
                IsolationAdmissionTable::<1>::new(IsolationMode::TotalMicrovm, 14, 9).unwrap();
            let first_route =
                route_isolation_application(&mut first_admission, &mut first, selected).unwrap();
            let sibling_route =
                route_isolation_application(&mut sibling_admission, &mut sibling, selected).unwrap();
            let first_endpoint = *first_route.endpoint();
            let sibling_endpoint = *sibling_route.endpoint();
            assert_ne!(first_endpoint, sibling_endpoint);
            *first.active_guest_mut(first_endpoint).unwrap() = 33;

            first_route.retire_in(&mut first_admission).unwrap();
            assert!(matches!(
                first.retire_guest(&first_endpoint),
                Err(ApplicationMicrovmError::Backend(FactoryError::Destroy))
            ));
            assert_eq!(first.active(), Some(first_endpoint));
            assert_eq!(first.factory().last_destroyed_guest, Some(33));
            assert_eq!(first.factory().destroy_calls, 1);
            assert_eq!(
                first.active_guest(first_endpoint),
                Err(ApplicationMicrovmAccessError::Retiring)
            );
            assert!(matches!(
                sibling.retire_guest(&first_endpoint),
                Err(ApplicationMicrovmError::WrongEndpoint)
            ));
            assert!(sibling_route.is_live_in(&sibling_admission));
            assert_eq!(sibling.active_guest(sibling_endpoint), Ok(&3));

            let (first_retired, sibling_retired) = if sibling_first {
                sibling_route.retire_in(&mut sibling_admission).unwrap();
                let sibling_retired = sibling.retire_guest(&sibling_endpoint).unwrap();
                assert_eq!(first.active(), Some(first_endpoint));
                assert_eq!(first.factory().last_destroyed_guest, Some(33));
                assert_eq!(first.factory().destroy_calls, 1);
                first.factory_mut().fail_destroy = false;
                (
                    first.retire_guest(&first_endpoint).unwrap(),
                    sibling_retired,
                )
            } else {
                first.factory_mut().fail_destroy = false;
                let first_retired = first.retire_guest(&first_endpoint).unwrap();
                assert!(sibling_route.is_live_in(&sibling_admission));
                assert_eq!(sibling.active_guest(sibling_endpoint), Ok(&3));
                sibling_route.retire_in(&mut sibling_admission).unwrap();
                (
                    first_retired,
                    sibling.retire_guest(&sibling_endpoint).unwrap(),
                )
            };
            assert_eq!(first_retired.endpoint(), first_endpoint);
            assert_eq!(sibling_retired.endpoint(), sibling_endpoint);
            assert_eq!(first.active(), None);
            assert_eq!(sibling.active(), None);
            assert_eq!(first.factory().destroy_calls, 2);
            assert_eq!(first.factory().last_destroyed_guest, Some(33));
            assert_eq!(sibling.factory().destroy_calls, 1);
            assert_eq!(sibling.factory().last_destroyed_guest, Some(3));
        }
    }

    #[test]
    fn stale_endpoint_and_second_active_launch_fail_closed() {
        let expected = spec(3);
        let mut backend = PreparedMicrovmApplicationBackend::new(Factory::default());
        let mut admission =
            IsolationAdmissionTable::<2>::new(IsolationMode::TotalMicrovm, 14, 9).unwrap();
        let first = route_isolation_application(&mut admission, &mut backend, expected).unwrap();
        let endpoint = *first.endpoint();
        let stale = ApplicationMicrovmEndpoint {
            launch_generation: endpoint.launch_generation() + 1,
            spec: expected,
        };
        assert_eq!(
            backend.active_guest(stale),
            Err(ApplicationMicrovmAccessError::WrongEndpoint)
        );
        assert_eq!(
            backend.revoke(&stale),
            Err(ApplicationMicrovmError::WrongEndpoint)
        );
        let second = IsolationApplicationSpec::new(
            ObjectId(0xa2),
            expected.application(),
            4,
            expected.application_artifact(),
            expected.system_generation(),
            expected.policy_generation(),
            IsolationPlacement::Microvm,
        )
        .unwrap();
        assert!(matches!(
            route_isolation_application(&mut admission, &mut backend, second),
            Err(IsolationApplicationRouteError::Backend {
                reason: IsolationUnavailableReason::VmmResource,
                error: ApplicationMicrovmError::AlreadyRunning,
            })
        ));
        assert_eq!(backend.active(), Some(endpoint));
    }

    #[test]
    fn admitted_guest_transfer_rechecks_identity_and_is_one_use() {
        let expected = spec(3);
        let mut factory = AdmittedApplicationGuestFactory::new(expected, 0x55_u64);
        assert_eq!(
            factory.prepare(spec(4)),
            Err((
                IsolationUnavailableReason::InterfaceTransport,
                AdmittedApplicationGuestError::BindingMismatch,
            ))
        );
        assert_eq!(factory.prepare(expected), Ok(0x55));
        assert_eq!(
            factory.prepare(expected),
            Err((
                IsolationUnavailableReason::VmmResource,
                AdmittedApplicationGuestError::AlreadyConsumed,
            ))
        );
    }
}
