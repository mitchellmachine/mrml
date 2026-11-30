use super::*;
use mrml_kernel::arch::x86_64::UserContext;
use mrml_kernel::{PhysAddr, PhysicalExtent, Priority};

fn context(root: u64) -> UserContext {
    UserContext::new(PhysAddr::new(root).unwrap(), 0x400000, 0x70000000).unwrap()
}
pub(super) struct Tasks {
    pub(super) runtime: TaskRuntime<3, 4>,
    pub(super) supervisor: TaskId,
    pub(super) task: TaskId,
    pub(super) peer: TaskId,
    pub(super) endpoint: EndpointGrant,
    pub(super) image: Capability,
}
impl Tasks {
    pub(super) fn new() -> Self {
        let mut runtime = TaskRuntime::new(1000, 1).unwrap();
        let supervisor = runtime.create(Priority::NORMAL, context(0x1000)).unwrap();
        let task = runtime
            .create_for_construction(Priority::NORMAL, context(0x2000))
            .unwrap();
        let peer = runtime.create(Priority::NORMAL, context(0x3000)).unwrap();
        let caps = runtime.capabilities_mut(supervisor).unwrap();
        let root = caps
            .insert(ObjectId(10), Rights::SIGNAL.union(Rights::DELEGATE))
            .unwrap();
        let image = caps
            .insert(ObjectId(11), Rights::WRITE.union(Rights::DELEGATE))
            .unwrap();
        Self {
            runtime,
            supervisor,
            task,
            peer,
            endpoint: EndpointGrant {
                object: ObjectId(10),
                root,
            },
            image,
        }
    }
    fn stage(&mut self, role: RenderTaskRole) -> Result<(), ProjectionError> {
        stage_render_task(
            &mut self.runtime,
            self.supervisor,
            self.task,
            self.peer,
            self.endpoint,
            role,
        )
    }
    fn provider(&self, stride: u32) -> RenderTaskRole {
        RenderTaskRole::Provider {
            target: GraphicsBufferDescriptor::new(
                ObjectId(11),
                1,
                PhysicalExtent::new(4, 2).unwrap(),
                stride,
                u64::from(stride) * 2,
                GraphicsFormat::Rgba8Srgb,
            )
            .unwrap(),
            write_root: self.image,
        }
    }
}

#[test]
fn real_task_grants_install_and_revoke_independently() {
    let mut t = Tasks::new();
    t.stage(t.provider(16)).unwrap();
    let entry = *t.runtime.context(t.task).unwrap();
    assert_eq!((entry.r14, entry.r15), (t.peer.token(), 11));
    let image = Capability::from_token(entry.r12);
    let reply = Capability::from_token(entry.r13);
    let check = |t: &Tasks, cap, right, object| {
        t.runtime
            .authorize_capability_exact(t.task, cap, right, ObjectId(object))
    };
    assert!(check(&t, image, Rights::WRITE, 11).is_ok());
    assert!(check(&t, reply, Rights::SIGNAL, 10).is_ok());
    assert!(check(&t, image, Rights::READ, 11).is_err());
    t.runtime.revoke_capability(t.supervisor, t.image).unwrap();
    assert!(check(&t, image, Rights::WRITE, 11).is_err());
    assert!(check(&t, reply, Rights::SIGNAL, 10).is_ok());
    t.runtime
        .revoke_capability(t.supervisor, t.endpoint.root)
        .unwrap();
    assert!(check(&t, reply, Rights::SIGNAL, 10).is_err());
    assert!(t.runtime.construction_pending(t.task).unwrap());
}

#[test]
fn client_has_only_signal_and_cannot_overwrite_an_installed_binding() {
    let mut t = Tasks::new();
    t.stage(RenderTaskRole::Client).unwrap();
    let entry = *t.runtime.context(t.task).unwrap();
    assert_eq!((entry.r12, entry.r14, entry.r15), (0, t.peer.token(), 0));
    assert!(
        t.runtime
            .authorize_capability_exact(
                t.task,
                Capability::from_token(entry.r13),
                Rights::SIGNAL,
                t.endpoint.object
            )
            .is_ok()
    );
    assert_eq!(
        t.stage(t.provider(16)),
        Err(ProjectionError::OccupiedRegisters)
    );
    assert_eq!(*t.runtime.context(t.task).unwrap(), entry);
}

#[test]
fn failed_second_grant_does_not_publish_the_first() {
    let mut t = Tasks::new();
    let entry = *t.runtime.context(t.task).unwrap();
    assert_eq!(t.stage(t.provider(20)), Err(ProjectionError::InvalidTarget));
    let wrong = t
        .runtime
        .capabilities_mut(t.supervisor)
        .unwrap()
        .insert(ObjectId(99), Rights::WRITE.union(Rights::DELEGATE))
        .unwrap();
    t.image = wrong;
    assert!(matches!(
        t.stage(t.provider(16)),
        Err(ProjectionError::Runtime(_))
    ));
    assert_eq!(*t.runtime.context(t.task).unwrap(), entry);
    // Successful subsequent projection requires a pristine destination.
    t.stage(RenderTaskRole::Client).unwrap();
}

#[test]
fn supervisor_cannot_be_installed_as_the_local_transport_peer() {
    let mut t = Tasks::new();
    t.peer = t.supervisor;
    assert_eq!(
        t.stage(RenderTaskRole::Client),
        Err(ProjectionError::InvalidEndpoint)
    );
    assert_eq!(t.runtime.context(t.task).unwrap().r13, 0);
}

#[test]
fn quarantined_and_stale_tasks_cannot_receive_an_endpoint() {
    let mut t = Tasks::new();
    let expected = t.peer;
    t.peer = TaskId::from_token(expected.token() + (1 << 32));
    assert!(matches!(
        t.stage(RenderTaskRole::Client),
        Err(ProjectionError::Runtime(_))
    ));
    t.peer = expected;
    t.runtime.quarantine_construction_target(t.task).unwrap();
    assert_eq!(
        t.stage(RenderTaskRole::Client),
        Err(ProjectionError::TaskState)
    );
}
