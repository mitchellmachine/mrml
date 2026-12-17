//! Opt-in, host-only Storage result endpoint conformance fixture.
//! These in-memory tasks are not guest identities or native release owners.

use mrml_kernel::{
    Capability, ControlEvent, Endpoint, ObjectId, PhysAddr, Priority, Rights, TaskId, TaskRuntime,
    TaskRuntimeError, arch::x86_64::UserContext,
};

const STORAGE_ENDPOINT: ObjectId = ObjectId(0x5354_4f52);
const OTHER_ENDPOINT: ObjectId = ObjectId(0x4f54_4845);
const DESKTOP_ENDPOINT: ObjectId = ObjectId(0x4445_534b);
const RECORD: [u8; 12] = *b"MRMLCOW\0\x01\0\0\0";
const COMPLETE: [u8; 1] = [1];

struct HostedRun {
    runtime: TaskRuntime<3, 4>,
    receiver: TaskId,
    storage: TaskId,
    desktop: TaskId,
    storage_endpoint: Endpoint,
    other_endpoint: Endpoint,
    desktop_endpoint: Endpoint,
    storage_signal: Capability,
    other_signal: Capability,
    desktop_signal: Capability,
    completed: bool,
}

impl HostedRun {
    fn new() -> Self {
        let mut runtime = TaskRuntime::<3, 4>::new(1000, 10).unwrap();
        let mut create = |page| {
            let context =
                UserContext::new(PhysAddr::new(page).unwrap(), 0x40_0000, 0x70_0000).unwrap();
            runtime.create(Priority::NORMAL, context).unwrap()
        };
        let receiver = create(0x10_0000);
        let storage = create(0x11_0000);
        let desktop = create(0x12_0000);
        let storage_signal = runtime
            .capabilities_mut(storage)
            .unwrap()
            .insert(STORAGE_ENDPOINT, Rights::SIGNAL)
            .unwrap();
        let other_signal = runtime
            .capabilities_mut(storage)
            .unwrap()
            .insert(OTHER_ENDPOINT, Rights::SIGNAL)
            .unwrap();
        let desktop_signal = runtime
            .capabilities_mut(desktop)
            .unwrap()
            .insert(DESKTOP_ENDPOINT, Rights::SIGNAL)
            .unwrap();
        Self {
            runtime,
            receiver,
            storage,
            desktop,
            storage_endpoint: Endpoint::new(STORAGE_ENDPOINT),
            other_endpoint: Endpoint::new(OTHER_ENDPOINT),
            desktop_endpoint: Endpoint::new(DESKTOP_ENDPOINT),
            storage_signal,
            other_signal,
            desktop_signal,
            completed: false,
        }
    }

    fn storage_message(&mut self, payload: &[u8]) -> u64 {
        self.runtime
            .deliver_ipc(
                self.storage,
                self.receiver,
                &mut self.storage_endpoint,
                self.storage_signal,
                payload,
                &[],
            )
            .unwrap()
    }

    fn wrong_endpoint(&mut self, payload: &[u8]) -> u64 {
        self.runtime
            .deliver_ipc(
                self.storage,
                self.receiver,
                &mut self.other_endpoint,
                self.other_signal,
                payload,
                &[],
            )
            .unwrap()
    }

    fn desktop_message(&mut self, payload: &[u8]) -> u64 {
        self.runtime
            .deliver_ipc(
                self.desktop,
                self.receiver,
                &mut self.desktop_endpoint,
                self.desktop_signal,
                payload,
                &[],
            )
            .unwrap()
    }

    fn receive_storage(&mut self, sequence: u64) -> Result<Vec<u8>, &'static str> {
        let ControlEvent::Message(envelope) = self
            .runtime
            .receive_control(self.receiver)
            .map_err(|_| "missing current-run message")?
        else {
            return Err("unexpected control event");
        };
        if envelope.sender() != self.storage
            || envelope.endpoint() != STORAGE_ENDPOINT
            || envelope.sequence() != sequence
            || envelope.message().authorize_no_capabilities().is_err()
        {
            return Err("wrong producer, endpoint, sequence, or delegated authority");
        }
        Ok(envelope.message().payload().to_vec())
    }

    /// The exact record remains local until a second message from this run's
    /// original producer and endpoint confirms host protocol completion.
    fn completed_result(
        &mut self,
        record_sequence: u64,
        completion_sequence: u64,
    ) -> Result<[u8; 12], &'static str> {
        if self.completed {
            return Err("current run already completed");
        }
        if completion_sequence != record_sequence.checked_add(1).ok_or("sequence exhausted")? {
            return Err("nonconsecutive completion");
        }
        let record: [u8; 12] = self
            .receive_storage(record_sequence)?
            .try_into()
            .map_err(|_| "wrong record length")?;
        if record != RECORD {
            return Err("wrong Storage record");
        }
        if self.receive_storage(completion_sequence)?.as_slice() != COMPLETE {
            return Err("missing terminal completion");
        }
        if !matches!(
            self.runtime.receive_control(self.receiver),
            Err(TaskRuntimeError::InboxEmpty)
        ) {
            return Err("additional current-run message");
        }
        self.runtime
            .revoke_capability(self.storage, self.storage_signal)
            .map_err(|_| "current-run signal revocation failed")?;
        self.completed = true;
        Ok(record)
    }
}

fn main() {
    let mut valid = HostedRun::new();
    let record = valid.storage_message(&RECORD);
    let complete = valid.storage_message(&COMPLETE);
    assert_eq!(valid.completed_result(record, complete), Ok(RECORD));
    assert!(valid.completed_result(record, complete).is_err());
    assert!(
        valid
            .runtime
            .deliver_ipc(
                valid.storage,
                valid.receiver,
                &mut valid.storage_endpoint,
                valid.storage_signal,
                &RECORD,
                &[],
            )
            .is_err()
    );

    let mut desktop = HostedRun::new();
    let snapshot = desktop.desktop_message(&RECORD);
    let complete = desktop.storage_message(&COMPLETE);
    assert!(desktop.completed_result(snapshot, complete).is_err());

    let mut wrong = HostedRun::new();
    let record = wrong.wrong_endpoint(&RECORD);
    let complete = wrong.storage_message(&COMPLETE);
    assert!(wrong.completed_result(record, complete).is_err());

    let mut missing = HostedRun::new();
    let record = missing.storage_message(&RECORD);
    assert!(missing.completed_result(record, record + 1).is_err());

    let mut overlong = HostedRun::new();
    let record = overlong.storage_message(&[RECORD.as_slice(), &[0]].concat());
    let complete = overlong.storage_message(&COMPLETE);
    assert!(overlong.completed_result(record, complete).is_err());

    let mut later = HostedRun::new();
    let record = later.storage_message(&RECORD);
    let complete = later.storage_message(&COMPLETE);
    assert_eq!(later.completed_result(record, complete), Ok(RECORD));
    println!(
        "hosted_storage_result=complete desktop=refused wrong_endpoint=refused missing_completion=refused overlong=refused later_run=complete native_teardown=not_checked"
    );
}
