//! Supervisor-side pairing for the existing two-peer queue. The broker supplies
//! its original admission and capability tables on every transition. Policy
//! comes from owner-selected state independent of package bytes and guest frames.
use mrml_interface_graphics_render_v1 as wire;
use mrml_kernel::{
    Capability, CapabilitySpace, IsolationAdmissionTable, IsolationApplicationSpec, IsolationMode,
    IsolationPlacement, IsolationServiceSpec, MicrovmInterfaceQueueConsumer,
    MicrovmInterfaceQueueError, MicrovmInterfaceQueueIdentity, MicrovmInterfaceQueuePair,
    MicrovmInterfaceQueueProvider, MicrovmInterfaceRequestNotification,
    MicrovmInterfaceResponseNotification, MicrovmPeerPageProjection, ObjectId, Rights,
    RoutedIsolationApplication, RoutedIsolationService, TotalMicrovmClass,
};

/// An exact owner-selected pair and its two directional call objects. The broker
/// assigns a fresh binding generation and call objects for every installation.
#[derive(Clone, Copy)]
pub struct RenderPeerPolicy {
    pub application: IsolationApplicationSpec,
    pub graphics: IsolationServiceSpec,
    /// Payload digest independently selected by the active release.
    pub service_artifact: [u8; 64],
    pub call_objects: [ObjectId; 2],
    pub binding_generation: u64,
}

/// The supervisor retains the measurement with the guest constructed from the
/// independently verified service executable.
#[derive(Debug)]
pub struct RenderServiceEndpoint<S> {
    artifact: [u8; 64],
    endpoint: S,
}

impl<S> RenderServiceEndpoint<S> {
    pub fn launch<E>(
        image: &mrml_kernel::VerifiedExecutable<'_>,
        selected_artifact: &[u8; 64],
        launch: impl FnOnce(&mrml_kernel::VerifiedExecutable<'_>) -> Result<S, E>,
    ) -> Result<Self, RenderServiceLaunchError<E>> {
        let artifact = image.artifact();
        if artifact.kind() != mrml_kernel::ArtifactKind::ServiceImage
            || artifact.digest() != selected_artifact
        {
            return Err(RenderServiceLaunchError::WrongImage);
        }
        let endpoint = launch(image).map_err(RenderServiceLaunchError::Backend)?;
        Ok(Self {
            artifact: *artifact.digest(),
            endpoint,
        })
    }

    pub fn into_endpoint(self) -> S {
        self.endpoint
    }

    pub fn endpoint(&self) -> &S {
        &self.endpoint
    }

    #[cfg(test)]
    pub(crate) fn fixture(artifact: [u8; 64], endpoint: S) -> Self {
        Self { artifact, endpoint }
    }
}

#[derive(Debug, PartialEq, Eq)]
pub enum RenderServiceLaunchError<E> {
    WrongImage,
    Backend(E),
}

#[derive(Debug, PartialEq, Eq)]
pub enum PeerError {
    WrongPair,
    GrantDenied,
    StaleLaunch,
    InvalidFrame,
    PendingCall,
    Queue(MicrovmInterfaceQueueError),
}

impl From<MicrovmInterfaceQueueError> for PeerError {
    fn from(error: MicrovmInterfaceQueueError) -> Self {
        Self::Queue(error)
    }
}

/// Both endpoints remain private to trusted routing code. A guest supplies
/// payload bytes only. Client and provider transitions must be invoked by
/// their own authenticated local bridge.
pub struct RenderPeerPair<'a, A, S> {
    application: &'a RoutedIsolationApplication<A>,
    graphics: &'a RoutedIsolationService<RenderServiceEndpoint<S>>,
    projection: &'a MicrovmPeerPageProjection,
    call_objects: [ObjectId; 2],
    signals: [Capability; 2],
    consumer: MicrovmInterfaceQueueConsumer,
    provider: MicrovmInterfaceQueueProvider,
    pending: Option<wire::ReplaceOpaqueRequest>,
    accepted: Option<MicrovmInterfaceRequestNotification>,
    completed: Option<[u8; wire::RESPONSE_BYTES]>,
}

impl<'a, A, S> RenderPeerPair<'a, A, S> {
    #[allow(clippy::too_many_arguments)]
    pub fn bind<const N: usize, const C: usize>(
        policy: RenderPeerPolicy,
        application: &'a RoutedIsolationApplication<A>,
        graphics: &'a RoutedIsolationService<RenderServiceEndpoint<S>>,
        projection: &'a MicrovmPeerPageProjection,
        peers: [Capability; 2],
        signals: [Capability; 2],
        admission: &IsolationAdmissionTable<N>,
        caps: &CapabilitySpace<C>,
        page: &mut [u8],
    ) -> Result<Self, PeerError> {
        let app = application.spec();
        let service = policy.graphics;
        if admission.mode() != IsolationMode::TotalMicrovm
            || policy.application != app
            || app.placement() != IsolationPlacement::Microvm
            || graphics.class() != TotalMicrovmClass::MicrovmEligible
            || graphics.placement() != IsolationPlacement::Microvm
            || service != graphics.spec()
            || policy.service_artifact == app.application_artifact()
            || policy.service_artifact != graphics.endpoint().artifact
            || service.interface_generation() != wire::INTERFACE_GENERATION
            || app.system_generation() != graphics.system_generation()
            || app.policy_generation() != graphics.policy_generation()
            || app.domain() == graphics.domain()
            || projection.first_target() != app.domain()
            || projection.second_target() != graphics.domain()
            || policy.call_objects[0] == policy.call_objects[1]
            || policy.call_objects.iter().any(|object| {
                [
                    ObjectId(0),
                    app.domain(),
                    app.application(),
                    graphics.domain(),
                    graphics.interface(),
                ]
                .contains(object)
            })
        {
            return Err(PeerError::WrongPair);
        }
        let identity = MicrovmInterfaceQueueIdentity::new(
            wire::INTERFACE_FINGERPRINT,
            wire::INTERFACE_GENERATION,
            graphics.provider_generation(),
            app.system_generation(),
            app.policy_generation(),
            policy.binding_generation,
        )?;
        let (consumer, provider) =
            MicrovmInterfaceQueuePair::bind(identity, projection, peers[0], peers[1], caps)?
                .split();
        let pair = Self {
            application,
            graphics,
            projection,
            call_objects: policy.call_objects,
            signals,
            consumer,
            provider,
            pending: None,
            accepted: None,
            completed: None,
        };
        pair.authorize(admission, caps)?;
        pair.consumer.initialize(page, projection, caps)?;
        Ok(pair)
    }

    fn authorize<const N: usize, const C: usize>(
        &self,
        admission: &IsolationAdmissionTable<N>,
        caps: &CapabilitySpace<C>,
    ) -> Result<(), PeerError> {
        if !self.application.is_live_in(admission) || !self.graphics.is_live_in(admission) {
            return Err(PeerError::StaleLaunch);
        }
        if self
            .signals
            .iter()
            .zip(self.call_objects)
            .any(|(&signal, object)| caps.authorize_exact(signal, Rights::SIGNAL) != Ok(object))
        {
            return Err(PeerError::GrantDenied);
        }
        Ok(())
    }

    fn role(&self, presented: Capability, expected: Capability) -> Result<(), PeerError> {
        if presented == expected {
            Ok(())
        } else {
            Err(PeerError::GrantDenied)
        }
    }

    pub fn submit<const N: usize, const C: usize>(
        &mut self,
        admission: &IsolationAdmissionTable<N>,
        caps: &CapabilitySpace<C>,
        client: Capability,
        page: &mut [u8],
        frame: &[u8],
    ) -> Result<MicrovmInterfaceRequestNotification, PeerError> {
        self.authorize(admission, caps)?;
        self.role(client, self.signals[0])?;
        if self.pending.is_some() {
            return Err(PeerError::PendingCall);
        }
        let request =
            wire::ReplaceOpaqueRequest::decode(frame).map_err(|_| PeerError::InvalidFrame)?;
        let note =
            self.consumer
                .submit(page, self.projection, caps, wire::OP_REPLACE_OPAQUE, frame)?;
        self.pending = Some(request);
        Ok(note)
    }

    pub fn receive<const N: usize, const C: usize>(
        &mut self,
        admission: &IsolationAdmissionTable<N>,
        caps: &CapabilitySpace<C>,
        provider: Capability,
        page: &[u8],
        note: MicrovmInterfaceRequestNotification,
    ) -> Result<[u8; wire::REQUEST_BYTES], PeerError> {
        self.authorize(admission, caps)?;
        self.role(provider, self.signals[1])?;
        let expected = self.pending.as_ref().ok_or(PeerError::InvalidFrame)?;
        let mut snapshot = [0; wire::REQUEST_BYTES];
        let (_, op, len) =
            self.provider
                .receive_request(page, self.projection, caps, note, &mut snapshot)?;
        if op != wire::OP_REPLACE_OPAQUE
            || len != snapshot.len()
            || wire::ReplaceOpaqueRequest::decode(&snapshot).ok().as_ref() != Some(expected)
        {
            return Err(PeerError::InvalidFrame);
        }
        self.accepted = Some(note);
        Ok(snapshot)
    }

    pub fn respond<const N: usize, const C: usize>(
        &mut self,
        admission: &IsolationAdmissionTable<N>,
        caps: &CapabilitySpace<C>,
        provider: Capability,
        page: &mut [u8],
        note: MicrovmInterfaceRequestNotification,
        reply: &[u8; wire::RESPONSE_BYTES],
    ) -> Result<MicrovmInterfaceResponseNotification, PeerError> {
        self.authorize(admission, caps)?;
        self.role(provider, self.signals[1])?;
        if self.accepted != Some(note) {
            return Err(PeerError::InvalidFrame);
        }
        self.validate_reply(reply)?;
        let done = self.provider.respond(
            page,
            self.projection,
            caps,
            note.sequence(),
            wire::OP_REPLACE_OPAQUE,
            reply,
        )?;
        self.completed = Some(*reply);
        self.accepted = None;
        Ok(done)
    }

    pub fn collect<const N: usize, const C: usize>(
        &mut self,
        admission: &IsolationAdmissionTable<N>,
        caps: &CapabilitySpace<C>,
        client: Capability,
        page: &mut [u8],
        note: MicrovmInterfaceResponseNotification,
    ) -> Result<[u8; wire::RESPONSE_BYTES], PeerError> {
        self.authorize(admission, caps)?;
        self.role(client, self.signals[0])?;
        let expected = self.completed.ok_or(PeerError::InvalidFrame)?;
        let mut reply = [0; wire::RESPONSE_BYTES];
        let (op, len) =
            self.consumer
                .consume_response(page, self.projection, caps, note, &mut reply)?;
        if op != wire::OP_REPLACE_OPAQUE || len != reply.len() || reply != expected {
            return Err(PeerError::InvalidFrame);
        }
        self.pending = None;
        self.completed = None;
        Ok(reply)
    }

    fn validate_reply(&self, reply: &[u8]) -> Result<(), PeerError> {
        self.pending
            .as_ref()
            .and_then(|request| request.decode_response(reply))
            .map(|_| ())
            .ok_or(PeerError::InvalidFrame)
    }
}
