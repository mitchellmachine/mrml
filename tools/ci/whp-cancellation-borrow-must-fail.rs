//! Compile-fail check: MRML's joinable worker must reject a local guard borrow.
struct CancellationOwner(std::sync::atomic::AtomicBool);

impl CancellationOwner {
    fn observe(&self) {
        self.0.store(true, std::sync::atomic::Ordering::Release);
    }
}

fn main() {
    let owner = CancellationOwner(std::sync::atomic::AtomicBool::new(false));
    let borrowed = &owner;
    let worker = mrml_runtime::spawn_joinable(move || borrowed.observe())
        .ok()
        .expect("hosted worker start");
    assert!(worker.join());
}
