//! The broker owns observations, queue state and the provider. None of
//! these are command fields or capabilities supplied by a model/client.
use super::{Matvec, Shape};
use crate::MAX_INVOCATIONS;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Backend {
    Cpu,
    Gpu,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Reason {
    CpuOnly,
    UnknownLatency,
    LowerLatency,
    Deadline,
    PredictedDeadlineMiss,
    Hysteresis,
    SessionPinned,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Decision {
    pub backend: Backend,
    pub reason: Reason,
    pub cpu_ns: Option<u64>,
    pub gpu_ns: Option<u64>,
}

#[derive(Clone, Copy, Debug)]
pub struct CpuSample {
    pub shape: Shape,
    pub ns: u64,
}

/// Times for this exact shape/provider generation. Each required phase
/// must have a measurement. Transfer includes activation upload and result
/// readback. Resident allocations omit weight upload, warmed kernels omit setup.
#[derive(Clone, Copy, Debug)]
pub struct GpuEstimate {
    pub shape: Shape,
    pub queue_ns: Option<u64>,
    pub compute_ns: Option<u64>,
    pub transfer_ns: Option<u64>,
    pub resident: bool,
    pub weight_upload_ns: Option<u64>,
    pub warm: bool,
    pub warmup_ns: Option<u64>,
}
impl GpuEstimate {
    fn total(self, shape: Shape) -> Option<u64> {
        if self.shape != shape {
            return None;
        }
        let mut total = self
            .queue_ns?
            .checked_add(self.compute_ns?)?
            .checked_add(self.transfer_ns?)?;
        if !self.resident {
            total = total.checked_add(self.weight_upload_ns?)?;
        }
        if !self.warm {
            total = total.checked_add(self.warmup_ns?)?;
        }
        Some(total)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Failure {
    OutputLength,
    ProviderLost,
    NonFinite,
    SessionLost,
}

/// A previously authorized provider. A successful return fences all work and
/// readback into private staging. A failed submission is never replayed.
pub trait GpuMatvec {
    fn estimate(&self, command: Matvec<'_>) -> Option<GpuEstimate>;
    fn execute(&mut self, command: Matvec<'_>, staging: &mut [f32]) -> Result<(), Failure>;
}

/// Owner-side startup event for one provider generation. The initializer
/// signals only after preparation succeeds. A fresh generation starts pending.
/// The request path takes a single snapshot and never waits for startup.
#[derive(Default)]
pub struct ProviderReadiness(core::sync::atomic::AtomicBool);

impl ProviderReadiness {
    pub fn publish_ready(&self) {
        self.0.store(true, core::sync::atomic::Ordering::Release);
    }

    pub fn provider<'a>(
        &self,
        acquire: impl FnOnce() -> &'a mut dyn GpuMatvec,
    ) -> Option<&'a mut dyn GpuMatvec> {
        self.0
            .load(core::sync::atomic::Ordering::Acquire)
            .then(acquire)
    }
}

#[derive(Default)]
pub struct Selector {
    previous: Option<Backend>,
}

impl Selector {
    /// Use one scope per utterance (or per independent stateless request).
    /// The exclusive borrow serializes submissions and backend changes.
    pub fn begin<'a>(&'a mut self, gpu: Option<&'a mut dyn GpuMatvec>) -> Session<'a> {
        Session {
            selector: self,
            gpu,
            pinned: None,
            lost: false,
        }
    }
}

pub struct Session<'a> {
    selector: &'a mut Selector,
    gpu: Option<&'a mut dyn GpuMatvec>,
    pinned: Option<Backend>,
    lost: bool,
}

fn choose(
    previous: Option<Backend>,
    cpu: u64,
    gpu: u64,
    remaining: Option<u64>,
) -> (Backend, Reason) {
    let faster = if gpu < cpu {
        Backend::Gpu
    } else {
        Backend::Cpu
    };
    if let Some(budget) = remaining {
        if cpu.min(gpu) > budget {
            return (faster, Reason::PredictedDeadlineMiss);
        }
        if (cpu <= budget) != (gpu <= budget) {
            return (faster, Reason::Deadline);
        }
    }
    if let Some(current) = previous {
        let incumbent = if current == Backend::Cpu { cpu } else { gpu };
        if current != faster && incumbent - cpu.min(gpu) <= (incumbent / 10).max(50_000) {
            return (current, Reason::Hysteresis);
        }
    }
    (faster, Reason::LowerLatency)
}

impl Session<'_> {
    /// Deadline is the remaining time in nanoseconds at admission. It is a
    /// best-effort target, never a cancellation or permission to run twice.
    pub fn dispatch(
        &mut self,
        command: Matvec<'_>,
        output: &mut [f32],
        cpu: Option<CpuSample>,
        remaining_ns: Option<u64>,
    ) -> Result<Decision, Failure> {
        if self.lost {
            return Err(Failure::SessionLost);
        }
        let shape = command.matrix().shape();
        if output.len() != shape.rows {
            return Err(Failure::OutputLength);
        }
        let cpu_ns = cpu
            .filter(|sample| sample.shape == shape)
            .map(|sample| sample.ns);
        let gpu_ns = self
            .gpu
            .as_ref()
            .and_then(|p| p.estimate(command))
            .and_then(|e| e.total(shape));
        let (backend, reason) = if let Some(current) = self.pinned {
            (current, Reason::SessionPinned)
        } else if self.gpu.is_none() {
            (Backend::Cpu, Reason::CpuOnly)
        } else if let (Some(c), Some(g)) = (cpu_ns, gpu_ns) {
            choose(self.selector.previous, c, g, remaining_ns)
        } else {
            (Backend::Cpu, Reason::UnknownLatency)
        };
        let mut staging = [0.0; MAX_INVOCATIONS];
        let result = &mut staging[..shape.rows];
        match backend {
            Backend::Cpu => command.scalar(result),
            Backend::Gpu => {
                self.lost = true;
                self.gpu
                    .as_mut()
                    .ok_or(Failure::ProviderLost)?
                    .execute(command, result)?;
            }
        }
        if !result.iter().all(|v| v.is_finite()) {
            self.lost = true;
            return Err(Failure::NonFinite);
        }
        output.copy_from_slice(result);
        self.lost = false;
        self.pinned = Some(backend);
        self.selector.previous = Some(backend);
        Ok(Decision {
            backend,
            reason,
            cpu_ns,
            gpu_ns,
        })
    }
}
