//! Supervisor custody of the one-shot provider's private CPU target.
use super::{EndpointGrant, ProjectionError, RenderTaskRole, stage_render_task};
use crate::guest_service::TARGET_BYTES;
use core::cell::{Ref, RefCell};
use mrml_kernel::{
    Capability, CapabilityError, GraphicsBufferDescriptor, ObjectId, Rights, TaskId, TaskRuntime,
};

/// Constructed by the target owner from its authoritative descriptor and its
/// fixed private pixels. A draw frame never constructs or selects a backing.
pub struct PrivateRenderTarget {
    descriptor: GraphicsBufferDescriptor,
    pixels: [u8; TARGET_BYTES],
}

impl PrivateRenderTarget {
    pub fn new(descriptor: GraphicsBufferDescriptor, pixels: [u8; TARGET_BYTES]) -> Self {
        Self { descriptor, pixels }
    }

    pub fn into_pixels(self) -> [u8; TARGET_BYTES] {
        self.pixels
    }
}

#[derive(Debug, Eq, PartialEq)]
pub enum TargetError {
    Busy,
    Denied,
    Range,
    Projection(ProjectionError),
}

/// Keeps the original scheduler exclusively borrowed until all target bindings
/// finish. Its contents cannot be replaced with a different capability table.
pub struct RenderTargetSupervisor<'r, const T: usize, const C: usize> {
    runtime: RefCell<&'r mut TaskRuntime<T, C>>,
}

impl<'r, const T: usize, const C: usize> RenderTargetSupervisor<'r, T, C> {
    pub fn new(runtime: &'r mut TaskRuntime<T, C>) -> Self {
        Self {
            runtime: RefCell::new(runtime),
        }
    }
}

/// Holds the original scheduler and takes ownership of the backing. Only the
/// supervisor calls this adapter, after establishing who owns the target.
#[must_use]
pub struct ProviderTargetBinding<'a, 'r, const T: usize, const C: usize> {
    supervisor: &'a RenderTargetSupervisor<'r, T, C>,
    owner: TaskId,
    root: Capability,
    target: PrivateRenderTarget,
    provider: TaskId,
    signal: Capability,
    signal_object: ObjectId,
    write: Capability,
    closing: bool,
}

impl<'a, 'r, const T: usize, const C: usize> ProviderTargetBinding<'a, 'r, T, C> {
    /// Leave the worker suspended. Return the original backing on any failure.
    #[allow(clippy::too_many_arguments)]
    pub fn stage(
        issuer: &'a RenderTargetSupervisor<'r, T, C>,
        supervisor: TaskId,
        provider: TaskId,
        peer: TaskId,
        reply: EndpointGrant,
        selected: GraphicsBufferDescriptor,
        write_root: Capability,
        target: PrivateRenderTarget,
    ) -> Result<Self, (TargetError, PrivateRenderTarget)> {
        if target.descriptor != selected {
            return Err((TargetError::Denied, target));
        }
        let Ok(mut scheduler) = issuer.runtime.try_borrow_mut() else {
            return Err((TargetError::Busy, target));
        };
        let role = RenderTaskRole::Provider {
            target: selected,
            write_root,
        };
        if let Err(e) = stage_render_task(&mut scheduler, supervisor, provider, peer, reply, role) {
            return Err((TargetError::Projection(e), target));
        }
        let entry = scheduler
            .context(provider)
            .expect("staged task remains under exclusive scheduler custody");
        Ok(Self {
            supervisor: issuer,
            owner: supervisor,
            root: write_root,
            target,
            provider,
            signal: Capability::from_token(entry.r13),
            signal_object: reply.object,
            write: Capability::from_token(entry.r12),
            closing: false,
        })
    }

    fn checked_write(
        &self,
        caller: TaskId,
        grant: Capability,
    ) -> Result<Ref<'a, TaskRuntime<T, C>>, TargetError> {
        if self.closing || caller != self.provider || grant != self.write {
            return Err(TargetError::Denied);
        }
        let runtime = Ref::map(
            self.supervisor
                .runtime
                .try_borrow()
                .map_err(|_| TargetError::Busy)?,
            |r| &**r,
        );
        runtime
            .authorize_capability_exact(
                caller,
                grant,
                Rights::WRITE,
                self.target.descriptor.object(),
            )
            .map_err(|_| TargetError::Denied)?;
        Ok(runtime)
    }

    pub fn authorize_write(&self, caller: TaskId, grant: Capability) -> Result<(), TargetError> {
        self.checked_write(caller, grant).map(drop)
    }

    /// Let the trusted supervisor inspect the staged provider entry while both
    /// projected leaves are live. Calling this does not schedule the worker.
    pub fn with_staged_entry<R>(
        &self,
        inspect: impl FnOnce(&mrml_kernel::arch::x86_64::UserContext) -> R,
    ) -> Result<R, TargetError> {
        let runtime = self.checked_write(self.provider, self.write)?;
        if runtime.construction_pending(self.provider) != Ok(true)
            || runtime.construction_quarantined(self.provider) != Ok(false)
        {
            return Err(TargetError::Denied);
        }
        runtime
            .authorize_capability_exact(
                self.provider,
                self.signal,
                Rights::SIGNAL,
                self.signal_object,
            )
            .map_err(|_| TargetError::Denied)?;
        Ok(inspect(
            runtime
                .context(self.provider)
                .map_err(|_| TargetError::Denied)?,
        ))
    }

    /// Owner withdrawal of this target's dedicated WRITE parent, including
    /// its descendants. The independently supplied reply parent stays live.
    pub fn withdraw_target_write(&self) -> Result<(), TargetError> {
        let mut runtime = self
            .supervisor
            .runtime
            .try_borrow_mut()
            .map_err(|_| TargetError::Busy)?;
        runtime
            .revoke_capability(self.owner, self.root)
            .map_err(|_| TargetError::Denied)
    }

    /// The dispatcher supplies its authenticated task and an already-copied
    /// slice. The original capability table stays borrowed through the write.
    pub fn write(
        &mut self,
        caller: TaskId,
        grant: Capability,
        offset: u64,
        bytes: &[u8],
    ) -> Result<(), TargetError> {
        let _scheduler = self.checked_write(caller, grant)?;
        let start = usize::try_from(offset).map_err(|_| TargetError::Range)?;
        let end = start.checked_add(bytes.len()).ok_or(TargetError::Range)?;
        if bytes.is_empty() {
            return Err(TargetError::Range);
        }
        self.target
            .pixels
            .get_mut(start..end)
            .ok_or(TargetError::Range)?
            .copy_from_slice(bytes);
        Ok(())
    }

    /// Stop writes first and retire only this worker's two derived handles.
    /// A busy or uncertain retirement returns the closed binding for retry.
    pub fn retire(mut self) -> Result<PrivateRenderTarget, (TargetError, Self)> {
        self.closing = true;
        if let Err(error) = self.withdraw_leaves() {
            return Err((error, self));
        }
        Ok(self.target)
    }

    fn withdraw_leaves(&self) -> Result<(), TargetError> {
        let mut runtime = self
            .supervisor
            .runtime
            .try_borrow_mut()
            .map_err(|_| TargetError::Busy)?;
        for (cap, rights, object) in [
            (self.write, Rights::WRITE, self.target.descriptor.object()),
            (self.signal, Rights::SIGNAL, self.signal_object),
        ] {
            let caps = runtime
                .capabilities(self.provider)
                .map_err(|_| TargetError::Denied)?;
            match caps.authorize_exact(cap, rights) {
                Ok(id) if id == object => runtime
                    .revoke_capability(self.provider, cap)
                    .map_err(|_| TargetError::Denied)?,
                Err(CapabilityError::Invalid) => continue,
                _ => return Err(TargetError::Denied),
            }
        }
        Ok(())
    }
}

#[cfg(test)]
#[path = "tests/target.rs"]
mod tests;
