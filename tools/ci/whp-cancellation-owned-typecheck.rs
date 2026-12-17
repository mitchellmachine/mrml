//! Host-only type check of MRML's owned joinable-worker boundary.
struct CancellationOwner(std::sync::atomic::AtomicBool);

impl CancellationOwner {
    fn observe(&self) {
        self.0.store(true, std::sync::atomic::Ordering::Release);
    }
}

fn main() {
    let owner = CancellationOwner(std::sync::atomic::AtomicBool::new(false));
    let worker = mrml_runtime::spawn_joinable(move || owner.observe())
        .ok()
        .expect("hosted worker start");
    assert!(worker.join());
    println!("mrml_joinable=owned_move confirmed_join=true scoped_borrow=unavailable");
}
