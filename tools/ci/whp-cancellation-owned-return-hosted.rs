//! Host-only owned-return model using MRML's real joinable worker API.
use std::sync::mpsc::{Receiver, Sender, channel};

struct View(Box<u8>);

impl View {
    fn identity(&self) -> *const u8 {
        self.0.as_ref() as *const u8
    }
}

#[derive(Clone, Copy)]
enum Case {
    Exact,
    MissingWatchdog,
    Mismatched,
}

struct Coordinator {
    secondary: mrml_runtime::JoinHandle,
    watchdog: mrml_runtime::JoinHandle,
    secondary_return: Receiver<View>,
    watchdog_return: Receiver<View>,
    expected_secondary: *const u8,
    expected_watchdog: *const u8,
}

fn send_view(view: View, sender: Sender<View>) {
    assert!(sender.send(view).is_ok(), "hosted owner still receives");
}

impl Coordinator {
    fn start(case: Case) -> Self {
        let secondary_view = View(Box::new(1));
        let watchdog_view = View(Box::new(2));
        let expected_secondary = secondary_view.identity();
        let expected_watchdog = watchdog_view.identity();
        let (secondary_send, secondary_return) = channel();
        let (watchdog_send, watchdog_return) = channel();
        let (to_secondary, to_watchdog) = match case {
            Case::Mismatched => (watchdog_view, secondary_view),
            _ => (secondary_view, watchdog_view),
        };
        let secondary = mrml_runtime::spawn_joinable(move || {
            send_view(to_secondary, secondary_send);
        })
        .ok()
        .expect("hosted secondary start");
        let watchdog = mrml_runtime::spawn_joinable(move || {
            if !matches!(case, Case::MissingWatchdog) {
                send_view(to_watchdog, watchdog_send);
            }
        })
        .ok()
        .expect("hosted watchdog start");
        Self {
            secondary,
            watchdog,
            secondary_return,
            watchdog_return,
            expected_secondary,
            expected_watchdog,
        }
    }

    fn finish(self) -> bool {
        // Reap both workers regardless of either result; no receive waits.
        let secondary_joined = self.secondary.join();
        let watchdog_joined = self.watchdog.join();
        let secondary = self.secondary_return.try_recv().ok();
        let watchdog = self.watchdog_return.try_recv().ok();
        secondary_joined
            && watchdog_joined
            && secondary.as_ref().map(View::identity) == Some(self.expected_secondary)
            && watchdog.as_ref().map(View::identity) == Some(self.expected_watchdog)
    }
}

fn main() {
    assert!(Coordinator::start(Case::Exact).finish());
    assert!(!Coordinator::start(Case::MissingWatchdog).finish());
    assert!(!Coordinator::start(Case::Mismatched).finish());
    println!(
        "mrml_joinable=two_confirmed owned_views=exact missing=refused mismatch=refused native_owner=unverified"
    );
}
