//! Inert, host-only receive/voluntary-exit check. The owner supplies the local
//! activation and role independently of the expected exchange. No queue,
//! publication, or guest entry is available from this fixture.
#[cfg(feature = "stopped-replacement-fixture")]
#[path = "stopped_blocked_entry.rs"]
pub(crate) mod blocked_entry;
#[cfg(feature = "stopped-replacement-fixture")]
#[path = "stopped_image_pages.rs"]
pub(crate) mod image_pages;


use mrml_kernel::{
    ObjectId, ReceivedMessage, TaskId, TaskRuntime, TaskTermination, TaskTerminationDispatch,
};
use mrml_package_format::ActivatedSystemRelease;

#[derive(Clone, Copy, PartialEq, Eq)]
enum WorkloadRole {
    Ping,
    Pong,
}

impl WorkloadRole {
    fn incoming(self) -> &'static [u8; 4] {
        match self {
            Self::Ping => b"pong",
            Self::Pong => b"ping",
        }
    }
}

#[derive(Clone, Copy)]
struct ExpectedReceive {
    activation: ActivatedSystemRelease,
    role: WorkloadRole,
    workload: TaskId,
    local_relay: TaskId,
    endpoint: ObjectId,
    sequence: u64,
}

#[derive(Debug, PartialEq, Eq)]
enum Refusal {
    Selection,
    Receiver,
    Receive,
    Message,
    Termination,
}

struct LocalRuntime<'a> {
    activation: ActivatedSystemRelease,
    role: WorkloadRole,
    runtime: &'a mut TaskRuntime<2, 1>,
}

struct PendingExit<'a> {
    runtime: &'a mut TaskRuntime<2, 1>,
    workload: TaskId,
}

impl<'a> LocalRuntime<'a> {
    fn receive(self, expected: &ExpectedReceive) -> Result<PendingExit<'a>, Refusal> {
        if self.activation != expected.activation || self.role != expected.role {
            return Err(Refusal::Selection);
        }
        if self.runtime.current() != Some(expected.workload) {
            return Err(Refusal::Receiver);
        }
        // The envelope itself does not name its receiver or its runtime.
        let received: ReceivedMessage = self
            .runtime
            .receive_ipc_envelope_bounded(expected.workload, 4, 0)
            .map_err(|_| Refusal::Receive)?;
        if received.sender() != expected.local_relay
            || received.endpoint() != expected.endpoint
            || received.sequence() != expected.sequence
            || received.message().payload() != expected.role.incoming()
        {
            return Err(Refusal::Message);
        }
        Ok(PendingExit {
            runtime: self.runtime,
            workload: expected.workload,
        })
    }
}

impl PendingExit<'_> {
    // The scheduler validates the pending retirement on this same runtime and
    // consumes it. The returned value remains its ordinary successor dispatch.
    fn validate(self, exit: TaskTermination) -> Result<TaskTerminationDispatch, Refusal> {
        if exit.task() != self.workload {
            return Err(Refusal::Termination);
        }
        self.runtime
            .dispatch_after_termination(exit)
            .map_err(|_| Refusal::Termination)
    }
}

mod tests {
    use super::*;
    use mrml_kernel::{Endpoint, PhysAddr, Priority, Rights, arch::x86_64::UserContext};

    fn activation(sequence: u64, release: u8) -> mrml_package_format::ActivatedSystemRelease {
        use mrml_package_format::{
            ActivatedSystemGeneration, ActivatedSystemRelease, SystemReleaseIdentity,
        };
        let generation =
            ActivatedSystemGeneration::new(1, [2; 64], [3; 64], sequence, 5, 6).unwrap();
        let identity =
            SystemReleaseIdentity::from_digests([release; 64], [7; 64], Some([9; 64])).unwrap();
        ActivatedSystemRelease::new(generation, identity)
    }

    const ENDPOINT: ObjectId = ObjectId(0x71);

    fn fixture(payload: &[u8], role: WorkloadRole) -> (TaskRuntime<2, 1>, ExpectedReceive) {
        let mut runtime = TaskRuntime::new(1000, 1).unwrap();
        let mut task = |root, entry| {
            let context = UserContext::new(PhysAddr::new(root).unwrap(), entry, 0x70_0000).unwrap();
            runtime.create(Priority::NORMAL, context).unwrap()
        };
        let workload = task(0x20_0000, 0x40_0000);
        let local_relay = task(0x30_0000, 0x50_0000);
        let handle = runtime
            .capabilities_mut(local_relay)
            .unwrap()
            .insert(ENDPOINT, Rights::SIGNAL)
            .unwrap();
        let mut endpoint = Endpoint::new(ENDPOINT);
        runtime
            .deliver_ipc(local_relay, workload, &mut endpoint, handle, payload, &[])
            .unwrap();
        runtime.start();
        assert_eq!(runtime.current(), Some(workload));
        let expected = ExpectedReceive {
            activation: activation(5, 8),
            role,
            workload,
            local_relay,
            endpoint: ENDPOINT,
            sequence: 1,
        };
        (runtime, expected)
    }

    fn owner(runtime: &mut TaskRuntime<2, 1>, role: WorkloadRole) -> LocalRuntime<'_> {
        // Inert selection, held independently of the request and inbox.
        LocalRuntime {
            activation: activation(5, 8),
            role,
            runtime,
        }
    }

    #[test]
    fn each_role_requires_its_receive_and_one_voluntary_exit() {
        for (role, bytes) in [(WorkloadRole::Ping, b"pong"), (WorkloadRole::Pong, b"ping")] {
            let (mut runtime, expected) = fixture(bytes, role);
            let pending = owner(&mut runtime, role).receive(&expected).unwrap();
            let exit = pending.runtime.terminate_current().unwrap();
            let next = pending.validate(exit).unwrap();
            assert_eq!(
                next.user().map(|(task, _)| task),
                Some(expected.local_relay)
            );
            assert!(runtime.dispatch_after_termination(exit).is_err());
            assert_eq!(
                owner(&mut runtime, role).receive(&expected).err(),
                Some(Refusal::Receiver)
            );
        }
    }

    #[test]
    fn wrong_activation_role_or_task_generation_preserves_the_inbox() {
        let role = WorkloadRole::Ping;
        let (mut runtime, expected) = fixture(b"pong", role);
        let stale = TaskId::from_token(expected.workload.token() + (1_u64 << 32));
        for (wrong, refusal) in [
            (
                ExpectedReceive {
                    activation: activation(6, 8),
                    ..expected
                },
                Refusal::Selection,
            ),
            (
                ExpectedReceive {
                    role: WorkloadRole::Pong,
                    ..expected
                },
                Refusal::Selection,
            ),
            (
                ExpectedReceive {
                    workload: stale,
                    ..expected
                },
                Refusal::Receiver,
            ),
        ] {
            assert_eq!(
                owner(&mut runtime, role).receive(&wrong).err(),
                Some(refusal)
            );
        }
        assert!(owner(&mut runtime, role).receive(&expected).is_ok());
    }

    #[test]
    fn local_message_must_match_endpoint_sender_sequence_and_payload() {
        fn refused(payload: &[u8], change: impl FnOnce(&mut ExpectedReceive)) {
            let role = WorkloadRole::Ping;
            let (mut runtime, mut expected) = fixture(payload, role);
            change(&mut expected);
            assert_eq!(
                owner(&mut runtime, role).receive(&expected).err(),
                Some(Refusal::Message)
            );
            assert_eq!(
                owner(&mut runtime, role).receive(&expected).err(),
                Some(Refusal::Receive)
            );
        }
        refused(b"pong", |expected| {
            expected.endpoint = ObjectId(ENDPOINT.0 + 1)
        });
        refused(b"pong", |expected| expected.local_relay = expected.workload);
        refused(b"pong", |expected| expected.sequence += 1);
        refused(b"ping", |_| {});
    }

    #[test]
    fn matching_task_tokens_cannot_substitute_another_runtimes_exit() {
        let role = WorkloadRole::Pong;
        let (mut runtime, expected) = fixture(b"ping", role);
        let (mut other, _) = fixture(b"ping", role);
        let foreign = other.terminate_current().unwrap();
        assert_eq!(foreign.task(), expected.workload);
        let checked = owner(&mut runtime, role).receive(&expected).unwrap();
        let own = checked.runtime.terminate_current().unwrap();
        assert_eq!(checked.validate(foreign).err(), Some(Refusal::Termination));
        assert!(runtime.dispatch_after_termination(own).is_ok());
    }
}
