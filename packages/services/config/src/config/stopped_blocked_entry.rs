//! Read-only inspection before dispatch. The stopped owner authenticates the
//! image and registrations. The local task owner supplies its task and route.
//! Matching a saved instruction pointer does not attest the task's mapped bytes.
use super::{ExpectedReceive, WorkloadRole};
use crate::stopped_fixture::{MEMBERS, StoppedCustody, StoppedRegistrationIds};
use mrml_kernel::{Capability, Rights, TaskRuntime};

#[derive(Debug, PartialEq, Eq)]
enum EntryRefusal {
    Selection,
    Task,
    Context,
    Endpoint,
}

fn inspect<C: StoppedCustody>(
    custody: &C,
    registration: StoppedRegistrationIds,
    route: &ExpectedReceive,
    runtime: &TaskRuntime<2, 1>,
    send: Capability,
) -> Result<(), EntryRefusal> {
    let index = match route.role {
        WorkloadRole::Ping => 0,
        WorkloadRole::Pong => 1,
    };
    let lease = custody.lease();
    let member = &custody.completed_images()[index];
    let image = member.image();
    if lease.activation() != route.activation
        || lease.registrations()[index] != registration
        || (image.object(), member.ram(), member.vcpu()) != registration
        || (image.spec().domain(), *image.digest()) != MEMBERS[index]
    {
        return Err(EntryRefusal::Selection);
    }
    if route.workload == route.local_relay {
        return Err(EntryRefusal::Task);
    }
    for task in [route.workload, route.local_relay] {
        if runtime.construction_pending(task) != Ok(true)
            || runtime.construction_quarantined(task) != Ok(false)
            || runtime.validate_unique_page_table_root(task).is_err()
        {
            return Err(EntryRefusal::Task);
        }
    }
    let context = runtime
        .context(route.workload)
        .map_err(|_| EntryRefusal::Task)?;
    if context.instruction_pointer() != image.entry() || context.r14 != route.local_relay.token() {
        return Err(EntryRefusal::Context);
    }
    if context.r13 != send.token() {
        return Err(EntryRefusal::Endpoint);
    }
    runtime
        .authorize_capability_exact(route.workload, send, Rights::SIGNAL, route.endpoint)
        .map_err(|_| EntryRefusal::Endpoint)
}

pub(crate) fn check_signed_pair<C: StoppedCustody>(
    custody: &C,
    activation: mrml_package_format::ActivatedSystemRelease,
    registrations: [StoppedRegistrationIds; 2],
) {
    use mrml_kernel::{ObjectId, PhysAddr, Priority, TaskId, arch::x86_64::UserContext};
    for (i, role) in [WorkloadRole::Ping, WorkloadRole::Pong]
        .into_iter()
        .enumerate()
    {
        let entry = custody.completed_images()[i].image().entry();
        let mut runtime = TaskRuntime::new(1000, 1).unwrap();
        let mut blocked = |root, rip| {
            let context = UserContext::new(PhysAddr::new(root).unwrap(), rip, 0x70_0000).unwrap();
            runtime
                .create_for_construction(Priority::NORMAL, context)
                .unwrap()
        };
        let workload = blocked(0x20_0000, entry);
        let relay = blocked(0x30_0000, 0x50_0000);
        let endpoint = ObjectId(0x71);
        let route = ExpectedReceive {
            activation,
            role,
            workload,
            local_relay: relay,
            endpoint,
            sequence: 1,
        };
        let send = runtime
            .capabilities_mut(workload)
            .unwrap()
            .insert(endpoint, Rights::SIGNAL)
            .unwrap();
        let context = runtime.context_mut(workload).unwrap();
        context.r13 = send.token();
        context.r14 = relay.token();
        let check = |route: &ExpectedReceive, registration, runtime: &TaskRuntime<2, 1>| {
            inspect(custody, registration, route, runtime, send)
        };
        let registration = registrations[i];
        assert_eq!(check(&route, registration, &runtime), Ok(()));
        assert_eq!(
            check(&route, registrations[1 - i], &runtime),
            Err(EntryRefusal::Selection)
        );
        let swapped = ExpectedReceive {
            role: [WorkloadRole::Pong, WorkloadRole::Ping][i],
            ..route
        };
        assert_eq!(
            check(&swapped, registration, &runtime),
            Err(EntryRefusal::Selection)
        );
        let stale = ExpectedReceive {
            workload: TaskId::from_token(workload.token() + (1 << 32)),
            ..route
        };
        assert_eq!(
            check(&stale, registration, &runtime),
            Err(EntryRefusal::Task)
        );
        let wrong = ExpectedReceive {
            endpoint: ObjectId(0x72),
            ..route
        };
        assert_eq!(
            check(&wrong, registration, &runtime),
            Err(EntryRefusal::Endpoint)
        );
        let saved = *runtime.context(workload).unwrap();
        let mut wrong_entry =
            UserContext::new(saved.page_table(), entry + 1, saved.stack_pointer()).unwrap();
        wrong_entry.r13 = saved.r13;
        wrong_entry.r14 = saved.r14;
        *runtime.context_mut(workload).unwrap() = wrong_entry;
        assert_eq!(
            check(&route, registration, &runtime),
            Err(EntryRefusal::Context)
        );
        *runtime.context_mut(workload).unwrap() = saved;
        runtime.context_mut(workload).unwrap().r14 = workload.token();
        assert_eq!(
            check(&route, registration, &runtime),
            Err(EntryRefusal::Context)
        );
        runtime.context_mut(workload).unwrap().r14 = relay.token();
        assert_eq!(check(&route, registration, &runtime), Ok(()));
        runtime.revoke_capability(workload, send).unwrap();
        // The saved token and selected endpoint still match, but the task-local grant is gone.
        assert_eq!(runtime.context(workload).unwrap().r13, send.token());
        assert_eq!(check(&route, registration, &runtime), Err(EntryRefusal::Endpoint));
        assert_eq!(runtime.construction_pending(workload), Ok(true));
        assert!(runtime.current().is_none());
        runtime.quarantine_construction_target(workload).unwrap();
        assert_eq!(
            check(&route, registration, &runtime),
            Err(EntryRefusal::Task)
        );
        runtime.start();
        assert!(runtime.current().is_none());
    }
}
