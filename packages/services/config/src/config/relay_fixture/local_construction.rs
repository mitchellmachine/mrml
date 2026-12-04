//! Offline benchmark support for one supervisor's construction-blocked tasks.
//! A descriptor identifies inputs. Authority to update a task comes from the
//! exclusive local runtime and the two handles previously issued by its owner.
use mrml_kernel::{
    Capability, ObjectId, PhysAddr, Priority, Rights, TaskId, TaskRuntime,
    arch::x86_64::UserContext,
};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Selection {
    pub activation: mrml_package_format::ActivatedSystemRelease,
    pub manifest: [u8; 64],
    pub supervisor: [u8; 64],
    pub abi: [u8; 8],
    pub relay_image: [u8; 64],
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Backing {
    pub object: ObjectId,
    pub generation: u64,
    pub root: u64,
    pub entry: u64,
    pub stack_top: u64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct LocalInputs {
    pub selection: Selection,
    pub vm: u64,
    pub domain: ObjectId,
    pub workload_image: [u8; 64],
    pub vcpu_generation: u64,
    pub workload: Backing,
    pub relay: Backing,
    pub binding: u64,
    pub endpoint: ObjectId,
}

pub const ABI: [u8; 8] = *b"MRMLBLC1";

impl LocalInputs {
    /// Caller supplies its own retained measurements independently of the proposal.
    pub fn matches(&self, proposal: &Self) -> bool {
        self == proposal && self.valid()
    }
    fn valid(&self) -> bool {
        let s = &self.selection;
        s.abi == ABI
            && s.activation.release().has_runtime_inventory()
            && [s.manifest, s.supervisor, s.relay_image, self.workload_image]
                .iter()
                .all(|digest| *digest != [0; 64])
            && self.workload_image != s.relay_image
            && self.vm != 0
            && self.domain.0 != 0
            && self.vcpu_generation != 0
            && self.binding != 0
            && self.endpoint.0 != 0
            && self.workload.object != self.relay.object
            && self.workload.root != self.relay.root
            && [self.workload, self.relay].iter().all(|b| {
                b.object.0 != 0 && b.generation != 0 && b.root != 0 && b.root.is_multiple_of(4096)
            })
    }
}

#[derive(Debug, Eq, PartialEq)]
pub enum InstallError {
    Identity,
    Task,
    Grant,
    Closed,
    Cleanup,
}

/// Construct two blocked tasks in a fresh local runtime. A failure drops the
/// entire unpublished runtime. Neither an endpoint grant nor dispatch is possible here.
fn blocked_local_tasks(
    held: &LocalInputs,
) -> Result<(TaskRuntime<2, 1>, [TaskId; 2]), InstallError> {
    if !held.valid() {
        return Err(InstallError::Identity);
    }
    let mut runtime = TaskRuntime::new(1000, 1).map_err(|_| InstallError::Task)?;
    let mut blocked = |backing: Backing| {
        let root = PhysAddr::new(backing.root).map_err(|_| InstallError::Task)?;
        let context = UserContext::new(root, backing.entry, backing.stack_top)
            .map_err(|_| InstallError::Task)?;
        runtime
            .create_for_construction(Priority::NORMAL, context)
            .map_err(|_| InstallError::Task)
    };
    let tasks = [blocked(held.workload)?, blocked(held.relay)?];
    Ok((runtime, tasks))
}

/// Install exactly the destination-space handle and local peer in R13/R14.
/// Both tasks stay blocked. The pair owner retains commit and rollback.
fn install_local_inputs(
    runtime: &mut TaskRuntime<2, 1>,
    held: &LocalInputs,
    requested: &LocalInputs,
    tasks: [TaskId; 2],
    leaves: [Capability; 2],
) -> Result<(), InstallError> {
    if !held.matches(requested) {
        return Err(InstallError::Identity);
    }
    if tasks[0] == tasks[1] {
        return Err(InstallError::Task);
    }
    for (i, backing) in [held.workload, held.relay].iter().enumerate() {
        let task = tasks[i];
        if runtime.construction_pending(task) != Ok(true)
            || runtime.construction_quarantined(task) != Ok(false)
        {
            return Err(InstallError::Task);
        }
        let context = runtime.context(task).map_err(|_| InstallError::Task)?;
        if context.page_table().get() != backing.root
            || context.instruction_pointer() != backing.entry
            || context.stack_pointer() != backing.stack_top
            || (context.r13, context.r14) != (0, 0)
        {
            return Err(InstallError::Task);
        }
        runtime
            .authorize_capability_exact(task, leaves[i], Rights::SIGNAL, held.endpoint)
            .map_err(|_| InstallError::Grant)?;
    }
    // Exclusive borrow, unchanged scheduler and both identities already checked.
    for (i, task) in tasks.into_iter().enumerate() {
        let context = runtime.context_mut(task).map_err(|_| InstallError::Task)?;
        context.r13 = leaves[i].token();
        context.r14 = tasks[1 - i].token();
    }
    Ok(())
}

/// An isolated fixture supervisor. The runtime stays bound to its retained inputs.
pub struct LocalSupervisor {
    held: LocalInputs,
    runtime: TaskRuntime<2, 1>,
    tasks: [TaskId; 2],
    leaves: [Option<Capability>; 2],
    used: bool,
}
impl LocalSupervisor {
    pub fn new(held: LocalInputs) -> Result<Self, InstallError> {
        let (runtime, tasks) = blocked_local_tasks(&held)?;
        Ok(Self {
            held,
            runtime,
            tasks,
            leaves: [None; 2],
            used: false,
        })
    }
    pub fn tasks(&self) -> [TaskId; 2] {
        self.tasks
    }
    pub fn leaves(&self) -> [Option<Capability>; 2] {
        self.leaves
    }
    pub fn runtime(&self) -> &TaskRuntime<2, 1> {
        &self.runtime
    }

    /// A refusal closes this instance. The pair owner separately withdraws its peer.
    pub fn prepare(&mut self, proposal: &LocalInputs) -> Result<(), InstallError> {
        if self.used {
            return Err(InstallError::Closed);
        }
        self.used = true;
        if let Err(error) = self.install(proposal) {
            self.withdraw()?;
            return Err(error);
        }
        Ok(())
    }
    pub fn revoke_leaf(&mut self, task: TaskId, handle: Capability) -> Result<(), InstallError> {
        self.runtime
            .revoke_capability(task, handle)
            .map_err(|_| InstallError::Grant)
    }

    fn install(&mut self, proposal: &LocalInputs) -> Result<(), InstallError> {
        if !self.held.matches(proposal) {
            return Err(InstallError::Identity);
        }
        let tasks = self.tasks();
        for (i, task) in tasks.into_iter().enumerate() {
            if self.runtime.construction_pending(task) != Ok(true)
                || self.runtime.construction_quarantined(task) != Ok(false)
            {
                return Err(InstallError::Task);
            }
            let space = self
                .runtime
                .capabilities_mut(task)
                .map_err(|_| InstallError::Task)?;
            self.leaves[i] = Some(
                space
                    .insert(self.held.endpoint, Rights::SIGNAL)
                    .map_err(|_| InstallError::Grant)?,
            );
        }
        let [Some(workload), Some(relay)] = self.leaves else {
            return Err(InstallError::Grant);
        };
        install_local_inputs(
            &mut self.runtime,
            &self.held,
            proposal,
            tasks,
            [workload, relay],
        )
    }

    pub fn verify_leaves(&self) -> Result<(), InstallError> {
        for (i, task) in self.tasks.into_iter().enumerate() {
            let handle = self.leaves[i].ok_or(InstallError::Grant)?;
            if self.runtime.construction_pending(task) != Ok(true)
                || self.runtime.construction_quarantined(task) != Ok(false)
            {
                return Err(InstallError::Task);
            }
            let ctx = self.runtime.context(task).map_err(|_| InstallError::Task)?;
            if ctx.r13 != handle.token() || ctx.r14 != self.tasks[1 - i].token() {
                return Err(InstallError::Task);
            }
            self.runtime
                .authorize_capability_exact(task, handle, Rights::SIGNAL, self.held.endpoint)
                .map_err(|_| InstallError::Grant)?;
        }
        Ok(())
    }

    pub fn withdraw(&mut self) -> Result<(), InstallError> {
        self.used = true;
        let mut result = Ok(());
        for (i, task) in self.tasks().into_iter().enumerate() {
            if let Some(handle) = self.leaves[i] {
                if let Ok(ctx) = self.runtime.context_mut(task) {
                    ctx.r13 = 0;
                    ctx.r14 = 0;
                } else {
                    result = Err(InstallError::Cleanup);
                }
                let owner = self
                    .runtime
                    .capabilities(task)
                    .map(|space| space.authorize_exact(handle, Rights::SIGNAL));
                let released = match owner {
                    Ok(Err(mrml_kernel::CapabilityError::Invalid)) => true,
                    Ok(Ok(object)) if object == self.held.endpoint => {
                        self.runtime.revoke_capability(task, handle).is_ok()
                    }
                    _ => false,
                };
                if released {
                    self.leaves[i] = None;
                } else {
                    result = Err(InstallError::Cleanup);
                }
            }
        }
        result
    }
}
