//! Admission inside the compositor for one preselected surface attachment.
//! The broker supplies the authenticated application route, its original
//! capability table, and a compositor-private registry. A caller receives the
//! commit serial. It never receives the compositor's buffer-read capability.
use crate::{GraphicsObjectRegistry, RegisteredGraphicsObject};
use mrml_interface_gui_surface_v1 as abi;
use mrml_kernel::{
    Capability, CapabilitySpace, GraphicsProtocolError, IsolationAdmissionTable, IsolationMode,
    IsolationPlacement, ObjectId, Rights, RoutedIsolationApplication, SurfaceDataPlaneBinding,
};

#[derive(Clone, Copy)]
pub struct AttachmentScope {
    pub surface: abi::OpaqueHandle,
    pub output: abi::OpaqueHandle,
    pub buffer: abi::OpaqueHandle,
    pub logical_bounds: abi::LogicalRect,
    pub serial: u64,
}

#[derive(Debug, PartialEq, Eq)]
pub enum PresentError {
    WrongCaller,
    StaleRoute,
    Denied,
    StaleAttachment,
    WrongAttachment,
    NoCommit,
    Protocol(abi::SurfaceProtocolError),
    Admission(GraphicsProtocolError),
}

/// The trusted surface broker selects the three handles independently of the
/// call frame. Keep this endpoint in the compositor. Withdrawing an underlying
/// grant or registry entry also withdraws access to an accepted attachment.
pub struct SurfacePresentEndpoint<'a, A> {
    caller: &'a RoutedIsolationApplication<A>,
    signal: Capability,
    call_object: ObjectId,
    scope: AttachmentScope,
    objects: [RegisteredGraphicsObject; 3],
    accepted: Option<SurfaceDataPlaneBinding>,
}

impl AttachmentScope {
    fn resolve<const N: usize>(
        self,
        registry: &GraphicsObjectRegistry<N>,
    ) -> Result<[RegisteredGraphicsObject; 3], PresentError> {
        let get = |handle| {
            registry
                .get(handle)
                .map_err(|_| PresentError::StaleAttachment)
        };
        let objects = [get(self.surface)?, get(self.output)?, get(self.buffer)?];
        if !matches!(
            objects,
            [
                RegisteredGraphicsObject::Surface { .. },
                RegisteredGraphicsObject::Output { .. },
                RegisteredGraphicsObject::Buffer { .. },
            ]
        ) {
            return Err(PresentError::WrongAttachment);
        }
        Ok(objects)
    }
}

impl<'a, A> SurfacePresentEndpoint<'a, A> {
    #[allow(clippy::too_many_arguments)]
    pub fn bind<const N: usize, const C: usize, const P: usize, const O: usize>(
        caller: &'a RoutedIsolationApplication<A>,
        admission: &IsolationAdmissionTable<N>,
        call_object: ObjectId,
        signal: Capability,
        caller_caps: &CapabilitySpace<C>,
        scope: AttachmentScope,
        registry: &GraphicsObjectRegistry<O>,
        private_caps: &CapabilitySpace<P>,
    ) -> Result<Self, PresentError> {
        if scope.serial == 0 {
            return Err(PresentError::WrongAttachment);
        }
        let rect = scope.logical_bounds;
        mrml_kernel::LogicalRect::new(rect.x, rect.y, rect.width, rect.height)
            .map_err(PresentError::Admission)?;
        let objects = scope.resolve(registry)?;
        if call_object.0 == 0
            || call_object == caller.spec().domain()
            || call_object == caller.spec().application()
            || objects
                .iter()
                .any(|object| object.object() == call_object.0)
        {
            return Err(PresentError::Denied);
        }
        let endpoint = Self {
            caller,
            signal,
            call_object,
            scope,
            objects,
            accepted: None,
        };
        endpoint.validate(admission, caller_caps, registry, private_caps)?;
        Ok(endpoint)
    }

    fn validate<const N: usize, const C: usize, const P: usize, const O: usize>(
        &self,
        admission: &IsolationAdmissionTable<N>,
        caller_caps: &CapabilitySpace<C>,
        registry: &GraphicsObjectRegistry<O>,
        private_caps: &CapabilitySpace<P>,
    ) -> Result<(), PresentError> {
        if admission.mode() != IsolationMode::TotalMicrovm
            || self.caller.spec().placement() != IsolationPlacement::Microvm
            || !self.caller.is_live_in(admission)
        {
            return Err(PresentError::StaleRoute);
        }
        if caller_caps.authorize_exact(self.signal, Rights::SIGNAL) != Ok(self.call_object) {
            return Err(PresentError::Denied);
        }
        if self.scope.resolve(registry)? != self.objects {
            return Err(PresentError::StaleAttachment);
        }
        for (object, rights) in
            self.objects
                .iter()
                .zip([Rights::CONTROL, Rights::INSPECT, Rights::READ])
        {
            if private_caps.authorize_exact(object.capability(), rights)
                != Ok(ObjectId(object.object()))
            {
                return Err(PresentError::Denied);
            }
        }
        Ok(())
    }

    /// The dispatcher supplies the caller route from its own authenticated
    /// session. Only the signal handle and generation-1 call bytes are input
    /// from the client. Success acknowledges attachment admission.
    #[allow(clippy::too_many_arguments)]
    pub fn commit<const N: usize, const C: usize, const P: usize, const O: usize>(
        &mut self,
        authenticated: &RoutedIsolationApplication<A>,
        presented: Capability,
        admission: &IsolationAdmissionTable<N>,
        caller_caps: &CapabilitySpace<C>,
        registry: &mut GraphicsObjectRegistry<O>,
        private_caps: &CapabilitySpace<P>,
        bytes: &[u8],
    ) -> Result<u64, PresentError> {
        if !core::ptr::eq(authenticated, self.caller) {
            return Err(PresentError::WrongCaller);
        }
        if presented != self.signal {
            return Err(PresentError::Denied);
        }
        self.validate(admission, caller_caps, registry, private_caps)?;
        let (envelope, state) = abi::decode_surface_call(bytes).map_err(PresentError::Protocol)?;
        if state.logical_bounds != self.scope.logical_bounds
            || state.serial != self.scope.serial
            || envelope.surface != self.scope.surface
            || envelope.output != self.scope.output
            || envelope.buffer != self.scope.buffer
        {
            return Err(PresentError::WrongAttachment);
        }
        let binding = registry
            .admit_commit(private_caps, envelope, state)
            .map_err(PresentError::Admission)?;
        let serial = binding.serial();
        self.accepted = Some(binding);
        Ok(serial)
    }

    /// Reply synchronously on an authenticated invocation. A bare queue frame
    /// supplies only bytes. Its ticket carries no caller or grant identity.
    #[allow(clippy::too_many_arguments)]
    pub fn dispatch_commit<const N: usize, const C: usize, const P: usize, const O: usize>(
        &mut self,
        authenticated: &RoutedIsolationApplication<A>,
        presented: Capability,
        admission: &IsolationAdmissionTable<N>,
        caller_caps: &CapabilitySpace<C>,
        registry: &mut GraphicsObjectRegistry<O>,
        private_caps: &CapabilitySpace<P>,
        bytes: &[u8],
    ) -> [u8; abi::COMMIT_RESPONSE_BYTES] {
        let response = self
            .commit(
                authenticated,
                presented,
                admission,
                caller_caps,
                registry,
                private_caps,
                bytes,
            )
            .map_err(|error| match error {
                PresentError::WrongCaller
                | PresentError::Denied
                | PresentError::WrongAttachment => abi::CommitError::PermissionDenied,
                PresentError::StaleRoute
                | PresentError::StaleAttachment
                | PresentError::NoCommit => abi::CommitError::StaleObject,
                PresentError::Protocol(_) => abi::CommitError::InvalidRequest,
                PresentError::Admission(error) => {
                    crate::transport::commit_error_for_graphics(error)
                }
            });
        abi::encode_commit_response(response)
    }

    /// Compositor-side check immediately before using a retained binding.
    /// A newer commit to the same surface supersedes an older endpoint.
    pub fn current_attachment<const N: usize, const C: usize, const P: usize, const O: usize>(
        &self,
        admission: &IsolationAdmissionTable<N>,
        caller_caps: &CapabilitySpace<C>,
        registry: &GraphicsObjectRegistry<O>,
        private_caps: &CapabilitySpace<P>,
    ) -> Result<&SurfaceDataPlaneBinding, PresentError> {
        self.validate(admission, caller_caps, registry, private_caps)?;
        let binding = self.accepted.as_ref().ok_or(PresentError::NoCommit)?;
        if registry.current_serial(self.scope.surface) != Some(binding.serial()) {
            return Err(PresentError::StaleAttachment);
        }
        Ok(binding)
    }
}

#[cfg(test)]
mod tests;
