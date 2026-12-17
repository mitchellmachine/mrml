//! Host-only worker-return model; this issues no WHP partition authority.
use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
};

struct CancellationView;

struct WorkerOwner {
    worker: Option<mrml_runtime::JoinHandle>,
    cancellation: [Option<CancellationView>; 2],
    returned: Arc<AtomicBool>,
}

struct StoppedWorker {
    returned: Arc<AtomicBool>,
}

enum FinishError {
    CancellationOutstanding(WorkerOwner),
    JoinUnconfirmed,
}

impl WorkerOwner {
    fn start(gate: Arc<AtomicBool>) -> Self {
        let returned = Arc::new(AtomicBool::new(false));
        let worker_returned = Arc::clone(&returned);
        let worker = mrml_runtime::spawn_joinable(move || {
            while !gate.load(Ordering::Acquire) {
                std::thread::yield_now();
            }
            worker_returned.store(true, Ordering::Release);
        })
        .ok()
        .expect("hosted worker start");
        Self {
            worker: Some(worker),
            cancellation: [Some(CancellationView), Some(CancellationView)],
            returned,
        }
    }

    fn relinquish_primary(&mut self) {
        self.cancellation[0] = None;
    }

    fn relinquish_watchdog(&mut self) {
        self.cancellation[1] = None;
    }

    fn finish_with_join(
        mut self,
        observe_join: impl FnOnce(mrml_runtime::JoinHandle) -> bool,
    ) -> Result<StoppedWorker, FinishError> {
        if self.cancellation.iter().any(Option::is_some) {
            return Err(FinishError::CancellationOutstanding(self));
        }
        if !observe_join(self.worker.take().expect("one hosted worker")) {
            return Err(FinishError::JoinUnconfirmed);
        }
        Ok(StoppedWorker {
            returned: self.returned,
        })
    }

    fn finish(self) -> Result<StoppedWorker, FinishError> {
        self.finish_with_join(|worker| worker.join())
    }
}

fn main() {
    let gate = Arc::new(AtomicBool::new(false));
    let owner = WorkerOwner::start(Arc::clone(&gate));
    let mut owner = match owner.finish_with_join(|_| panic!("view must refuse before join")) {
        Err(FinishError::CancellationOutstanding(owner)) => owner,
        _ => panic!("cancellation view must prevent stopped token"),
    };
    owner.relinquish_primary();
    let mut owner = match owner.finish_with_join(|_| panic!("watchdog must refuse before join")) {
        Err(FinishError::CancellationOutstanding(owner)) => owner,
        _ => panic!("retained watchdog view must prevent stopped token"),
    };
    owner.relinquish_watchdog();
    gate.store(true, Ordering::Release);
    let stopped = match owner.finish() {
        Ok(stopped) => stopped,
        _ => panic!("joined hosted worker must return"),
    };
    assert!(stopped.returned.load(Ordering::Acquire));
    let failed_gate = Arc::new(AtomicBool::new(true));
    let mut failed_owner = WorkerOwner::start(failed_gate);
    failed_owner.relinquish_primary();
    failed_owner.relinquish_watchdog();
    let failed = failed_owner.finish_with_join(|worker| {
        assert!(worker.join(), "inert worker must be reaped");
        false // Model an unconfirmed native observation, not an OS join failure.
    });
    assert!(matches!(failed, Err(FinishError::JoinUnconfirmed)));
    println!(
        "hosted_worker=returned watchdog=held_after_primary_return unconfirmed_join=refused stopped_model=available whp_partition=unverified"
    );
}
