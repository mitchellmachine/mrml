//! Pre-entry construction for an explicitly selected two-member deployment.
//! The two staging areas are exclusive owner memory, never guest mappings.
use super::*;
use mrml_kernel::{
    IsolationApplicationSpec, IsolationLaunchError, PeError, PreparedIsolationApplicationRoute,
    prepare_isolation_application_route,
};
use mrml_package_format::{
    ComponentServiceLaunchHandoff, ComponentServicePlacement, SystemReleaseIdentity,
    resolve_activated_interface_catalog,
};

#[derive(Clone, Copy)]
pub struct MixedPairSelection<'a> {
    pub application_package: &'a str,
    pub application: IsolationApplicationSpec,
    pub service_package: &'a str,
    pub service: TotalServicePreparationBinding,
    pub interface_name: &'a str,
    pub fingerprint: [u8; 32],
}

/// The owner supplies the load address and separate, previously allocated
/// private scratch for each role. Neither value establishes placement.
pub struct PrivateImageStage<'buf, 'img> {
    pub image: &'buf VerifiedExecutable<'img>,
    pub backing: &'buf mut [u8],
    pub load_base: u64,
}

#[derive(Debug, Eq, PartialEq)]
pub enum MixedPairError {
    ReleaseMismatch,
    CatalogMismatch,
    BackingSize,
    Policy(ConfigError),
    Admission(IsolationLaunchError),
    Image(PeError),
}

/// Holds both preparations and the original admission table exclusively.
/// Dropping it cancels both slots and clears both loaded images. There is
/// deliberately no conversion from staging bytes to running-domain evidence.
pub struct PreparedMixedPair<'a, 'img> {
    admission: &'a mut IsolationAdmissionTable<2>,
    routes: Option<(
        PreparedIsolationApplicationRoute,
        PreparedIsolationServiceRoute,
    )>,
    application: PrivateImageStage<'a, 'img>,
    service: PrivateImageStage<'a, 'img>,
    entries: [u64; 2],
    release_identity: SystemReleaseIdentity,
    service_handoff: ComponentServiceLaunchHandoff,
}

impl PreparedMixedPair<'_, '_> {
    /// Export the selected provider binding for the same authenticated release.
    /// The caller must independently authenticate its release selection. The
    /// returned record describes the route and conveys no endpoint capabilities.
    pub fn service_handoff(
        &self,
        selected: SystemReleaseIdentity,
    ) -> Option<&ComponentServiceLaunchHandoff> {
        (selected == self.release_identity).then_some(&self.service_handoff)
    }

    /// Loaded bytes and virtual entry in each role's own address space.
    pub fn application_image(&self) -> (&[u8], u64) {
        (self.application.backing, self.entries[0])
    }

    pub fn service_image(&self) -> (&[u8], u64) {
        (self.service.backing, self.entries[1])
    }

    pub fn application(&self) -> (IsolationApplicationSpec, &VerifiedExecutable<'_>) {
        (
            self.routes.as_ref().expect("live preparation").0.spec(),
            self.application.image,
        )
    }

    pub fn service(&self) -> (IsolationServiceSpec, &VerifiedExecutable<'_>) {
        (
            self.routes.as_ref().expect("live preparation").1.spec(),
            self.service.image,
        )
    }
}

impl Drop for PreparedMixedPair<'_, '_> {
    fn drop(&mut self) {
        self.service.backing.fill(0);
        self.application.backing.fill(0);
        if let Some((application, service)) = self.routes.take() {
            let service = service.cancel(self.admission);
            let application = application.cancel(self.admission);
            // No method permits mutation of the table or either prepared
            // route during this borrow. Losing a slot here is an invariant error.
            service
                .and(application)
                .expect("exclusively held mixed preparation");
        }
    }
}

impl<const G: usize, const S: usize, const A: usize, const C: usize>
    RecoveredDeploymentTotalControlPlane<G, S, A, C, 2>
{
    /// Only for an installed two-member release. The authenticated catalog
    /// selects the provider, and recovered assignments select distinct domains.
    /// This prepares no IPC, device, execution capability or runnable guest.
    pub fn prepare_application_service<'a, 'img>(
        &'a mut self,
        selection: MixedPairSelection<'_>,
        generation: &[u8],
        catalog: &[u8],
        application: PrivateImageStage<'a, 'img>,
        service: PrivateImageStage<'a, 'img>,
    ) -> Result<PreparedMixedPair<'a, 'img>, MixedPairError> {
        let release = self.installed_admission().release();
        let app = selection.application;
        let identity = selection.service.identity;
        let policy = self
            .policy()
            .effective()
            .admit_service(selection.service.bounds)
            .map_err(MixedPairError::Policy)?;
        let spec = policy
            .service_spec(
                release.system_generation(),
                identity.domain(),
                identity.interface(),
                identity.interface_generation(),
                identity.provider_generation(),
                identity.class(),
            )
            .map_err(MixedPairError::Policy)?;
        if app.application() == ObjectId(0)
            || app.application_artifact() == *service.image.artifact().digest()
            || !release.matches_application_service_pair(
                app,
                selection.application_package,
                application.image,
                spec,
                selection.service_package,
                service.image,
            )
        {
            return Err(MixedPairError::ReleaseMismatch);
        }
        // Capacity two, two distinct members and distinct payloads: matching
        // the resolved provider digest unambiguously identifies this member.
        let binding = resolve_activated_interface_catalog(
            release.active(),
            generation,
            catalog,
            selection.application_package,
            selection.interface_name,
            spec.policy_generation(),
            spec.domain().0,
            spec.interface().0,
            ComponentServicePlacement::Microvm,
        )
        .map_err(|_| MixedPairError::CatalogMismatch)?;
        if binding.interface_fingerprint() != &selection.fingerprint
            || binding.interface_generation() != spec.interface_generation()
            || binding.provider_generation() != spec.provider_generation()
            || binding.consumer_artifact() != &app.application_artifact()
            || binding.provider_artifact() != service.image.artifact().digest()
        {
            return Err(MixedPairError::CatalogMismatch);
        }
        if application.backing.len() != application.image.image().image_size() as usize
            || service.backing.len() != service.image.image().image_size() as usize
        {
            return Err(MixedPairError::BackingSize);
        }
        let release_identity = release.active_release().release();
        let table = self.admission_mut();
        let client =
            prepare_isolation_application_route(table, app).map_err(MixedPairError::Admission)?;
        let provider = match prepare_isolation_service_route(table, spec) {
            Ok(provider) => provider,
            Err(error) => {
                client.cancel(table).map_err(MixedPairError::Admission)?;
                return Err(MixedPairError::Admission(error));
            }
        };
        let mut pair = PreparedMixedPair {
            admission: table,
            routes: Some((client, provider)),
            application,
            service,
            entries: [0; 2],
            release_identity,
            service_handoff: binding,
        };
        pair.entries[0] = pair
            .application
            .image
            .image()
            .materialize_at(pair.application.backing, pair.application.load_base)
            .map_err(MixedPairError::Image)?;
        pair.entries[1] = pair
            .service
            .image
            .image()
            .materialize_at(pair.service.backing, pair.service.load_base)
            .map_err(MixedPairError::Image)?;
        Ok(pair)
    }
}
