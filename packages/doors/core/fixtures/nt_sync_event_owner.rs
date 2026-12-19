//! Hosted event ownership with task-local capability checks and retirement.
#![forbid(unsafe_code)]

#[cfg(test)]
mod tests {
    use mrml_kernel::arch::x86_64::UserContext;
    use mrml_kernel::{
        Capability, IpcError, ObjectId, PhysAddr, Priority, Rights, TaskId, TaskRuntime,
        TaskRuntimeError, TaskTermination, TaskTerminationDispatchError,
    };
    use mrml_windows_compat::nt_sync::{Event, EventResetMode};

    #[derive(Clone, Copy, Debug, Eq, PartialEq)]
    struct EventId(ObjectId);

    struct OwnedEvent {
        id: EventId,
        grant: Capability,
        event: Event,
    }

    #[derive(Debug, Eq, PartialEq)]
    enum SetEventError {
        NoSuchEvent,
        Authorization(TaskRuntimeError),
    }

    #[derive(Clone, Copy, Debug, Eq, PartialEq)]
    struct PendingEventWait {
        task: TaskId,
        event: EventId,
    }

    struct HostedEventOwner {
        runtime: TaskRuntime<1, 2>,
        task: TaskId,
        next_id: u64,
        events: [Option<OwnedEvent>; 2],
        pending_wait: Option<PendingEventWait>,
    }

    impl HostedEventOwner {
        fn new() -> Self {
            let context = UserContext::new(
                PhysAddr::new(0x20_0000).unwrap(),
                0x40_0000,
                0x0000_7000_0000_0000,
            )
            .unwrap();
            let mut runtime = TaskRuntime::new(1_000, 1).unwrap();
            let task = runtime.create(Priority::NORMAL, context).unwrap();
            Self {
                runtime,
                task,
                next_id: 1,
                events: [None, None],
                pending_wait: None,
            }
        }

        // Trusted fixture setup issues a real task-runtime capability for
        // an event owned by this table. The fixture uses SIGNAL for mutation.
        fn admit(&mut self, rights: Rights) -> (EventId, Capability) {
            let slot = self.events.iter_mut().find(|slot| slot.is_none()).unwrap();
            let id = EventId(ObjectId(self.next_id));
            let next_id = self.next_id.checked_add(1).unwrap();
            let grant = self
                .runtime
                .capabilities_mut(self.task)
                .unwrap()
                .insert(id.0, rights)
                .unwrap();
            *slot = Some(OwnedEvent {
                id,
                grant,
                event: Event::new(EventResetMode::Manual, false),
            });
            self.next_id = next_id;
            (id, grant)
        }

        fn retire(&mut self, id: EventId) {
            let slot = self
                .events
                .iter_mut()
                .find(|slot| slot.as_ref().is_some_and(|entry| entry.id == id))
                .unwrap();
            self.runtime
                .revoke_capability(self.task, slot.as_ref().unwrap().grant)
                .unwrap();
            *slot = None;
        }

        fn set_event(&mut self, id: EventId, grant: Capability) -> Result<bool, SetEventError> {
            let entry = self
                .events
                .iter_mut()
                .flatten()
                .find(|entry| entry.id == id)
                .ok_or(SetEventError::NoSuchEvent)?;
            self.runtime
                .authorize_capability(self.task, grant, Rights::SIGNAL, entry.id.0)
                .map_err(SetEventError::Authorization)?;
            Ok(entry.event.set())
        }

        fn register_pending_wait(&mut self, id: EventId, grant: Capability) {
            assert!(self.pending_wait.is_none());
            assert_eq!(self.runtime.current(), Some(self.task));
            let entry = self
                .events
                .iter()
                .flatten()
                .find(|entry| entry.id == id)
                .unwrap();
            assert!(!entry.event.is_signaled());
            // This hosted observation uses INSPECT while the fixture task stays runnable.
            self.runtime
                .authorize_capability(self.task, grant, Rights::INSPECT, id.0)
                .unwrap();
            self.pending_wait = Some(PendingEventWait {
                task: self.task,
                event: id,
            });
        }

        fn finish_task_retirement(
            &mut self,
            retirement: TaskTermination,
        ) -> Result<Option<PendingEventWait>, TaskTerminationDispatchError> {
            let dispatch = self.runtime.dispatch_after_termination(retirement)?;
            // This single-task runtime always retires to idle.
            assert!(self.runtime.consume_idle_dispatch(dispatch).is_ok());
            Ok(self
                .pending_wait
                .take_if(|wait| wait.task == retirement.task()))
        }

        fn signals(&self) -> [Option<bool>; 2] {
            self.events
                .each_ref()
                .map(|slot| slot.as_ref().map(|entry| entry.event.is_signaled()))
        }
    }

    #[test]
    fn hosted_event_set_requires_live_object_and_signal_authority() {
        let mut owner = HostedEventOwner::new();
        let (primary, signal) = owner.admit(Rights::SIGNAL);
        let (peer, inspect) = owner.admit(Rights::INSPECT);
        let denied = Err(SetEventError::Authorization(TaskRuntimeError::Ipc(
            IpcError::Unauthorized,
        )));

        assert_eq!(owner.set_event(peer, signal), denied);
        assert_eq!(owner.set_event(peer, inspect), denied);
        assert_eq!(owner.signals(), [Some(false), Some(false)]);
        assert_eq!(owner.set_event(primary, signal), Ok(false));
        assert_eq!(owner.set_event(primary, signal), Ok(true));
        assert_eq!(owner.signals(), [Some(true), Some(false)]);

        owner.retire(primary);
        let (replacement, replacement_signal) = owner.admit(Rights::SIGNAL);
        assert_eq!(replacement, EventId(ObjectId(3)));
        assert_ne!(replacement_signal, signal);
        assert_eq!(
            owner.set_event(primary, replacement_signal),
            Err(SetEventError::NoSuchEvent)
        );
        assert_eq!(owner.set_event(replacement, signal), denied);
        assert_eq!(owner.signals(), [Some(false), Some(false)]);
        assert_eq!(owner.set_event(replacement, replacement_signal), Ok(false));
        assert_eq!(owner.signals(), [Some(true), Some(false)]);
    }

    #[test]
    fn hosted_task_retirement_withdraws_only_its_runtime_wait() {
        let mut owner = HostedEventOwner::new();
        let mut peer = HostedEventOwner::new();
        let (event, inspect) = owner.admit(Rights::INSPECT);
        let (peer_event, peer_inspect) = peer.admit(Rights::INSPECT);
        assert_eq!(owner.task, peer.task);
        assert_eq!(event, peer_event);
        owner.runtime.start();
        peer.runtime.start();
        owner.register_pending_wait(event, inspect);
        peer.register_pending_wait(peer_event, peer_inspect);
        let wait = Some(PendingEventWait {
            task: owner.task,
            event,
        });

        let retirement = owner.runtime.terminate_current().unwrap();
        assert_eq!(retirement.task(), owner.task);
        assert_eq!(owner.pending_wait, wait);
        assert_eq!(
            peer.finish_task_retirement(retirement),
            Err(TaskTerminationDispatchError::RetirementRuntimeMismatch)
        );
        assert_eq!(peer.pending_wait, wait);

        assert_eq!(owner.finish_task_retirement(retirement), Ok(wait));
        assert_eq!(owner.pending_wait, None);
        assert_eq!(
            owner.finish_task_retirement(retirement),
            Err(TaskTerminationDispatchError::NoPendingTermination)
        );
        assert_eq!(owner.signals(), [Some(false), None]);
        assert_eq!(peer.signals(), [Some(false), None]);
        assert_eq!(peer.pending_wait, wait);
        assert_eq!(peer.runtime.current(), Some(peer.task));
    }
}
