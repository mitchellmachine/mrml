//! Host-only worker-return model; this issues no WHP partition authority.
use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
};

struct CancellationView;

struct WorkerOwner {
    worker: Option<mrml_runtime::JoinHandle>,
    cancellation: Option<CancellationView>,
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
            cancellation: Some(CancellationView),
            returned,
        }
    }

    fn relinquish_cancellation(&mut self) {
        self.cancellation = None;
    }

    fn finish(mut self) -> Result<StoppedWorker, FinishError> {
        if self.cancellation.is_some() {
            return Err(FinishError::CancellationOutstanding(self));
        }
        if !self.worker.take().expect("one hosted worker").join() {
            return Err(FinishError::JoinUnconfirmed);
        }
        Ok(StoppedWorker {
            returned: self.returned,
        })
    }
}

fn main() {
    let gate = Arc::new(AtomicBool::new(false));
    let owner = WorkerOwner::start(Arc::clone(&gate));
    let mut owner = match owner.finish() {
        Err(FinishError::CancellationOutstanding(owner)) => owner,
        _ => panic!("cancellation view must prevent stopped token"),
    };
    owner.relinquish_cancellation();
    gate.store(true, Ordering::Release);
    let stopped = match owner.finish() {
        Ok(stopped) => stopped,
        _ => panic!("joined hosted worker must return"),
    };
    assert!(stopped.returned.load(Ordering::Acquire));
    println!(
        "hosted_worker=returned cancellation=relinquished stopped_model=available whp_partition=unverified"
    );
}
