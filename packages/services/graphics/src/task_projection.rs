//! Guest-kernel launch adapter for the bounded render protocol. Trusted setup
//! supplies a local peer task attached to an admitted transport and the exact
//! supervisor grants for this route. This step neither authenticates a remote
//! guest nor starts a task. Until transport installation completes both peers
//! must remain suspended.
use crate::guest_service::{HEIGHT, STRIDE, TARGET_BYTES, WIDTH};
use mrml_kernel::{
    Capability, GraphicsBufferDescriptor, GraphicsFormat, ObjectId, Rights, TaskId, TaskRuntime,
    TaskRuntimeError,
};

#[derive(Clone, Copy)]
pub struct EndpointGrant {
    pub object: ObjectId,
    pub root: Capability,
}

pub enum RenderTaskRole {
    Client,
    Provider {
        target: GraphicsBufferDescriptor,
        write_root: Capability,
    },
}

#[derive(Debug, PartialEq, Eq)]
pub enum ProjectionError {
    InvalidEndpoint,
    InvalidTarget,
    TaskState,
    OccupiedRegisters,
    Runtime(TaskRuntimeError),
}

impl From<TaskRuntimeError> for ProjectionError {
    fn from(value: TaskRuntimeError) -> Self {
        Self::Runtime(value)
    }
}

/// Project SIGNAL to the outgoing directional endpoint. Only the provider also
/// receives WRITE on the exact 4x2 RGBA image. No source handle enters the task.
pub fn stage_render_task<const TASKS: usize, const CAPS: usize>(
    runtime: &mut TaskRuntime<TASKS, CAPS>,
    supervisor: TaskId,
    task: TaskId,
    peer: TaskId,
    outgoing: EndpointGrant,
    role: RenderTaskRole,
) -> Result<(), ProjectionError> {
    if task == supervisor || task == peer || peer == supervisor || outgoing.object.0 == 0 {
        return Err(ProjectionError::InvalidEndpoint);
    }
    if !runtime.construction_pending(task)? || runtime.construction_quarantined(task)? {
        return Err(ProjectionError::TaskState);
    }
    if runtime.construction_quarantined(peer)? {
        return Err(ProjectionError::TaskState);
    }
    runtime.validate_unique_page_table_root(peer)?;
    runtime.validate_unique_page_table_root(task)?;
    let entry = runtime.context_mut(task)?;
    if entry.r12 | entry.r13 | entry.r14 | entry.r15 != 0 {
        return Err(ProjectionError::OccupiedRegisters);
    }
    runtime.authorize_capability_exact(
        supervisor,
        outgoing.root,
        Rights::SIGNAL.union(Rights::DELEGATE),
        outgoing.object,
    )?;

    let endpoint = (outgoing.root, Rights::SIGNAL);
    let (projection, target) = match role {
        RenderTaskRole::Client => (
            runtime.project_capabilities_for_construction(supervisor, task, &[endpoint])?,
            None,
        ),
        RenderTaskRole::Provider { target, write_root } => {
            if target.object() == outgoing.object
                || target.extent().width() != WIDTH
                || target.extent().height() != HEIGHT
                || target.stride() != STRIDE as u32
                || target.byte_length() != TARGET_BYTES as u64
                || target.format() != GraphicsFormat::Rgba8Srgb
            {
                return Err(ProjectionError::InvalidTarget);
            }
            runtime.authorize_capability_exact(
                supervisor,
                write_root,
                Rights::WRITE.union(Rights::DELEGATE),
                target.object(),
            )?;
            (
                runtime.project_capabilities_for_construction(
                    supervisor,
                    task,
                    &[endpoint, (write_root, Rights::WRITE)],
                )?,
                Some(target.object()),
            )
        }
    };
    let mut handles = projection.capabilities();
    // The projection above is atomic. It changes only the two capability spaces
    // and ancestry records under this exclusive borrow. The same task and
    // scheduler state preflighted above still own these registers.
    let entry = runtime
        .context_mut(task)
        .expect("projection preserves the preflighted task context");
    entry.r13 = handles.next().expect("projected signal endpoint").token();
    entry.r14 = peer.token();
    if let Some(object) = target {
        entry.r12 = handles
            .next()
            .expect("projected image write capability")
            .token();
        entry.r15 = object.0;
    }
    Ok(())
}

#[cfg(test)]
mod tests;

mod provider_target;
pub use provider_target::{
    PrivateRenderTarget, ProviderTargetBinding, RenderTargetSupervisor, TargetError,
};
