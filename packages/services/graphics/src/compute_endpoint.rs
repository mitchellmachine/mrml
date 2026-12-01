//! Owner-side handler for one admitted Q8_0 dot product. The bridge supplies
//! the authenticated application endpoint separately from request data.
use crate::matvec::{
    Matrix, Matvec, Shape,
    latency::{CpuSample, Decision, Session},
};
use core::{
    cell::RefCell,
    sync::atomic::{AtomicU64, Ordering},
};
use mrml_interface_graphics_compute_v1 as wire;
use mrml_kernel::{
    ActiveMicrovmProjectionPlan, ApplicationLaunch, ApplicationMicrovmEndpoint, ArtifactKind,
    Capability, CapabilitySpace, IsolationAdmissionTable, MicrovmProjectionKind, ObjectId, Rights,
    RoutedIsolationApplication, VerifiedExecutable,
};

static NEXT_FENCE: AtomicU64 = AtomicU64::new(1);

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ComputeError {
    Denied,
    Expired,
    Closed,
    WrongFence,
    InvalidInput,
    Execution,
    Exhausted,
    Busy,
}

#[derive(Clone, Copy, Debug)]
struct RowResult {
    pub value: f32,
    pub decision: Decision,
}

enum State {
    Ready,
    Completed(RowResult),
    Closed,
}

/// Trusted installation inputs. The guest supplies only its activation and the
/// delegated handle. The supervisor retains the original admission table, live
/// projection, staged application and capability space for this incarnation.
pub struct ComputeOwner<'a, const D: usize, const C: usize, const P: usize> {
    pub route: &'a RoutedIsolationApplication<ApplicationMicrovmEndpoint>,
    pub admission: &'a RefCell<IsolationAdmissionTable<D>>,
    pub projection: &'a (ApplicationMicrovmEndpoint, ActiveMicrovmProjectionPlan<P>),
    pub staged: &'a ApplicationLaunch,
    pub image: &'a VerifiedExecutable<'a>,
    pub caps: &'a mut CapabilitySpace<C>,
    pub compute_object: ObjectId,
}

pub struct OneShotRow<'a, const D: usize, const C: usize, const P: usize> {
    owner: ComputeOwner<'a, D, C, P>,
    grant: Capability,
    matrix: Matrix<'a>,
    executor: Session<'a>,
    cpu: Option<CpuSample>,
    now_ns: &'a dyn Fn() -> u64,
    expires_ns: u64,
    fence: u64,
    state: State,
}

/// CPU-only owner-side adapter for a single pre-bound activation. The ingress
/// supplies the authenticated source and presented leaf separately for each
/// call. The request frame can select neither a caller nor another buffer.
pub struct CpuRowDispatcher<'a, const D: usize, const C: usize, const P: usize> {
    row: OneShotRow<'a, D, C, P>,
    activation: [u8; 128],
}

impl<'a, const D: usize, const C: usize, const P: usize> CpuRowDispatcher<'a, D, C, P> {
    pub fn bind(
        owner: ComputeOwner<'a, D, C, P>,
        weights: &'a [u8; 34],
        activation: [u8; 128],
        selector: &'a mut crate::matvec::latency::Selector,
        now_ns: &'a dyn Fn() -> u64,
        expires_ns: u64,
    ) -> Result<Self, ComputeError> {
        let row = OneShotRow::bind(
            owner,
            weights,
            selector.begin(None),
            None,
            now_ns,
            expires_ns,
        )?;
        Ok(Self { row, activation })
    }

    /// Malformed frames produce no reply. Well-formed calls use the handler's
    /// typed errors and recheck the live route, grant and expiry.
    pub fn dispatch(
        &mut self,
        source: ApplicationMicrovmEndpoint,
        handle: Capability,
        frame: &[u8],
    ) -> Option<[u8; wire::REPLY_BYTES]> {
        let reply =
            match wire::ComputeCall::decode(frame, self.activation.len())? {
                wire::ComputeCall::Submit(request) => wire::ComputeReply::Submit(
                    self.row
                        .submit_row(source, handle, request, &self.activation),
                ),
                wire::ComputeCall::Collect(request) => {
                    wire::ComputeReply::Collect(self.row.collect_row(source, handle, request))
                }
            };
        Some(reply.encode())
    }

    pub fn retire(&mut self) {
        self.row.retire();
        self.activation.fill(0);
    }
}

impl<'a, const D: usize, const C: usize, const P: usize> OneShotRow<'a, D, C, P> {
    /// Takes custody of an already-projected, dedicated EXECUTE leaf. Binding
    /// never inserts capabilities. Failure before installation preserves it.
    /// The expiry and trusted monotonic clock use the same nanosecond timebase.
    pub fn bind(
        owner: ComputeOwner<'a, D, C, P>,
        weights: &'a [u8; 34],
        executor: Session<'a>,
        cpu: Option<CpuSample>,
        now_ns: &'a dyn Fn() -> u64,
        expires_ns: u64,
    ) -> Result<Self, ComputeError> {
        let spec = owner.route.spec();
        let image = owner.image.artifact();
        if owner.projection.0 != *owner.route.endpoint()
            || owner.route.endpoint().spec() != spec
            || owner.projection.1.descriptors().any(|d| {
                d.kind() != MicrovmProjectionKind::VirtualGpu && d.object() == owner.compute_object
            })
            || image.kind() != ArtifactKind::ApplicationImage
            || image.version() != spec.application_generation()
            || *image.digest() != spec.application_artifact()
            || !owner
                .projection
                .1
                .requirements()
                .matches_application(spec, owner.staged)
            || [ObjectId(0), spec.application(), spec.domain()].contains(&owner.compute_object)
            || !owner.route.is_live_in(
                &*owner
                    .admission
                    .try_borrow()
                    .map_err(|_| ComputeError::Busy)?,
            )
        {
            return Err(ComputeError::Denied);
        }
        let grant = owner
            .projection
            .1
            .descriptors()
            .find(|d| {
                d.kind() == MicrovmProjectionKind::VirtualGpu
                    && d.object() == owner.compute_object
                    && d.rights() == Rights::EXECUTE
            })
            .ok_or(ComputeError::Denied)?
            .capability();
        if owner.caps.authorize_exact(grant, Rights::EXECUTE) != Ok(owner.compute_object) {
            return Err(ComputeError::Denied);
        }
        if now_ns() >= expires_ns {
            return Err(ComputeError::Expired);
        }
        let matrix = Matrix::new(
            Shape {
                rows: 1,
                columns: 32,
            },
            weights,
        )
        .map_err(|_| ComputeError::InvalidInput)?;
        let fence = NEXT_FENCE
            .try_update(Ordering::Relaxed, Ordering::Relaxed, |id| id.checked_add(1))
            .map_err(|_| ComputeError::Exhausted)?;
        Ok(Self {
            owner,
            grant,
            matrix,
            executor,
            cpu,
            now_ns,
            expires_ns,
            fence,
            state: State::Ready,
        })
    }

    /// The owner may withdraw the binding between execution and collection.
    /// Release private results first. A retired capability slot cannot be used
    /// again by this handler, even if the owner reuses the object identity.
    pub fn retire(&mut self) {
        self.state = State::Closed;
        let _ = self.owner.caps.revoke(self.grant);
    }

    fn authorize(
        &mut self,
        source: ApplicationMicrovmEndpoint,
        handle: Capability,
    ) -> Result<u64, ComputeError> {
        if matches!(self.state, State::Closed) {
            return Err(ComputeError::Closed);
        }
        if self.owner.route.endpoint() != &source || handle != self.grant {
            return Err(ComputeError::Denied);
        }
        let now_ns = (self.now_ns)();
        if now_ns >= self.expires_ns {
            self.retire();
            return Err(ComputeError::Expired);
        }
        if !self.owner.route.is_live_in(
            &*self
                .owner
                .admission
                .try_borrow()
                .map_err(|_| ComputeError::Busy)?,
        ) || self.owner.caps.authorize_exact(handle, Rights::EXECUTE)
            != Ok(self.owner.compute_object)
        {
            self.retire();
            return Err(ComputeError::Denied);
        }
        Ok(self.expires_ns - now_ns)
    }

    /// The dispatcher obtains source from its retained launch. Guests cannot
    /// choose a matrix, address, destination, provider or clock. A successful
    /// synchronous dispatch has fenced and read back into private storage.
    /// Resolve a generated request against a service-owned snapshot of the
    /// authorized activation view. This method cannot access a guest address.
    pub fn submit_row(
        &mut self,
        source: ApplicationMicrovmEndpoint,
        handle: Capability,
        request: wire::SubmitRowRequest,
        snapshot: &[u8],
    ) -> Result<wire::SubmitRowResponse, wire::SubmitRowError> {
        let remaining_ns = self.authorize(source, handle).map_err(submit_error)?;
        if !request.validate() || request.activation.length() != 128 {
            return Err(wire::SubmitRowError::InvalidRequest);
        }
        let start = usize::try_from(request.activation.offset())
            .map_err(|_| wire::SubmitRowError::InvalidRequest)?;
        let bytes = snapshot
            .get(start..)
            .and_then(|s| s.get(..128))
            .ok_or(wire::SubmitRowError::InvalidRequest)?;
        let mut activation = [0.0; 32];
        for (value, encoded) in activation.iter_mut().zip(bytes.chunks_exact(4)) {
            *value = f32::from_le_bytes(encoded.try_into().unwrap());
        }
        self.submit(source, handle, &activation, remaining_ns)
            .map_err(submit_error)
    }

    pub fn collect_row(
        &mut self,
        source: ApplicationMicrovmEndpoint,
        handle: Capability,
        request: wire::CollectRowRequest,
    ) -> Result<wire::CollectRowResponse, wire::CollectRowError> {
        let result = self
            .collect(source, handle, request.fence)
            .map_err(|e| match e {
                ComputeError::Denied | ComputeError::Expired => {
                    wire::CollectRowError::PermissionDenied
                }
                ComputeError::WrongFence | ComputeError::InvalidInput => {
                    wire::CollectRowError::InvalidRequest
                }
                _ => wire::CollectRowError::Unavailable,
            })?;
        use crate::matvec::latency::Reason;
        Ok(wire::CollectRowResponse {
            reason: match result.decision.reason {
                Reason::CpuOnly => wire::REASON_CPU_ONLY,
                Reason::UnknownLatency => wire::REASON_UNKNOWN_LATENCY,
                Reason::LowerLatency => wire::REASON_LOWER_LATENCY,
                Reason::Deadline => wire::REASON_DEADLINE,
                Reason::PredictedDeadlineMiss => wire::REASON_DEADLINE_MISS,
                Reason::Hysteresis => wire::REASON_HYSTERESIS,
                Reason::SessionPinned => wire::REASON_SESSION_PINNED,
            },
            value_bits: result.value.to_bits(),
            backend: match result.decision.backend {
                crate::matvec::latency::Backend::Cpu => wire::BACKEND_CPU,
                crate::matvec::latency::Backend::Gpu => wire::BACKEND_GPU,
            },
        })
    }

    fn submit(
        &mut self,
        source: ApplicationMicrovmEndpoint,
        handle: Capability,
        input: &[f32; 32],
        remaining_ns: u64,
    ) -> Result<u64, ComputeError> {
        if !matches!(self.state, State::Ready) {
            return Err(ComputeError::Closed);
        }
        let cmd = Matvec::new(self.matrix, input).map_err(|_| ComputeError::InvalidInput)?;
        self.state = State::Closed;
        let mut result = [0.0];
        let decision = match self
            .executor
            .dispatch(cmd, &mut result, self.cpu, Some(remaining_ns))
        {
            Ok(decision) => decision,
            Err(_) => {
                self.retire();
                return Err(ComputeError::Execution);
            }
        };
        self.state = State::Completed(RowResult {
            value: result[0],
            decision,
        });
        if let Err(error) = self.authorize(source, handle) {
            self.retire();
            return Err(error);
        }
        Ok(self.fence)
    }

    fn collect(
        &mut self,
        source: ApplicationMicrovmEndpoint,
        handle: Capability,
        fence: u64,
    ) -> Result<RowResult, ComputeError> {
        self.authorize(source, handle)?;
        let State::Completed(result) = self.state else {
            return Err(ComputeError::WrongFence);
        };
        if fence != self.fence {
            return Err(ComputeError::WrongFence);
        }
        self.retire();
        Ok(result)
    }
}
impl<const D: usize, const C: usize, const P: usize> Drop for OneShotRow<'_, D, C, P> {
    fn drop(&mut self) {
        self.retire();
    }
}

fn submit_error(error: ComputeError) -> wire::SubmitRowError {
    match error {
        ComputeError::Denied | ComputeError::Expired => wire::SubmitRowError::PermissionDenied,
        ComputeError::WrongFence | ComputeError::InvalidInput => {
            wire::SubmitRowError::InvalidRequest
        }
        _ => wire::SubmitRowError::Unavailable,
    }
}

#[cfg(test)]
mod tests;
