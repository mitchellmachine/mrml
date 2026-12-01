//! Guest-local owner for the single signed application launch. Only the
//! supervisor constructs this value. It never exports a task ID or mapping.
use mrml_kernel::arch::x86_64::{
    ApplicationAddressSpace, PageTableBuilder, PreallocatedPageTableStore, UserContext,
};
use mrml_kernel::{PhysAddr, Priority, ScheduleOutcome, TaskId, TaskRuntime, UserCallFrame};

pub(super) struct ApplicationTask {
    runtime: TaskRuntime<1, 0>,
    task: TaskId,
    layout: ApplicationAddressSpace<40>,
    tables: PageTableBuilder<PreallocatedPageTableStore>,
}

impl ApplicationTask {
    pub(super) fn start(
        layout: ApplicationAddressSpace<40>,
        tables: PageTableBuilder<PreallocatedPageTableStore>,
    ) -> Option<Self> {
        let context = UserContext::new(tables.root(), layout.entry(), layout.stack_top()).ok()?;
        let mut runtime = TaskRuntime::new(1_000, 1).ok()?;
        let task = runtime.create(Priority::NORMAL, context).ok()?;
        if !matches!(runtime.start(), ScheduleOutcome::Switch { from: None, to } if to == task) {
            return None;
        }
        let owner = Self {
            runtime,
            task,
            layout,
            tables,
        };
        owner.verify_layout()?;
        Some(owner)
    }

    fn verify_layout(&self) -> Option<()> {
        for mapping in self.layout.mappings() {
            self.tables.verify_mapped(mapping).ok()?;
        }
        Some(())
    }

    pub(super) fn context(&self) -> Option<&UserContext> {
        self.runtime.context(self.task).ok()
    }

    // The saved frame supplies user registers only. The scheduler supplies
    // the task and the trap entry reads the active root independently.
    fn caller(&self, active_root: PhysAddr) -> Option<TaskId> {
        let current = self.runtime.current()?;
        if current != self.task
            || self.tables.root() != active_root
            || self.context()?.page_table() != active_root
        {
            return None;
        }
        self.verify_layout()?;
        Some(current)
    }

    pub(super) fn exit(&mut self, active_root: PhysAddr, frame: &UserCallFrame) -> Option<()> {
        let caller = self.caller(active_root)?;
        let context = UserContext::from_user_call(active_root, frame).ok()?;
        *self.runtime.context_mut(caller).ok()? = context;
        let terminated = self.runtime.terminate_current().ok()?;
        (terminated.task() == caller && terminated.outcome() == ScheduleOutcome::Idle).then_some(())
    }
}
