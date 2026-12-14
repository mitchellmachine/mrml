use core::ffi::c_void;
use core::ptr;
use core::sync::atomic::{AtomicBool, Ordering};

use super::{CloseHandle, WaitForSingleObject};

const AF_UNSPEC: u16 = 0;
const WAIT_TIMEOUT: u32 = 258;

type Callback = unsafe extern "system" fn(*mut c_void, *mut c_void, i32);
type Register = unsafe extern "system" fn(u16, Callback, *mut c_void, u8, *mut *mut c_void) -> u32;

#[link(name = "kernel32")]
unsafe extern "system" {
    fn CreateEventW(
        attributes: *const c_void,
        manual_reset: i32,
        initial_state: i32,
        name: *const u16,
    ) -> *mut c_void;
    fn SetEvent(event: *mut c_void) -> i32;
}

#[link(name = "iphlpapi")]
unsafe extern "system" {
    fn NotifyRouteChange2(
        family: u16,
        callback: Callback,
        context: *mut c_void,
        initial_notification: u8,
        handle: *mut *mut c_void,
    ) -> u32;
    fn NotifyIpInterfaceChange(
        family: u16,
        callback: Callback,
        context: *mut c_void,
        initial_notification: u8,
        handle: *mut *mut c_void,
    ) -> u32;
    fn NotifyUnicastIpAddressChange(
        family: u16,
        callback: Callback,
        context: *mut c_void,
        initial_notification: u8,
        handle: *mut *mut c_void,
    ) -> u32;
    fn CancelMibChangeNotify2(handle: *mut c_void) -> u32;
}

unsafe extern "system" fn invalidate(event: *mut c_void, _row: *mut c_void, _kind: i32) {
    // SAFETY: context is the live manual-reset event. The owner closes it only
    // after cancellation has quiesced every registered callback. The OS row is
    // ignored, and the callback never waits or calls back into the owner.
    let _ = unsafe { SetEvent(event) };
}

/// One-shot read-only invalidation from Windows route, interface and address
/// notifications. A global change may invalidate an otherwise unrelated view.
pub struct RouteChangeMonitor {
    event: *mut c_void,
    subscriptions: [*mut c_void; 3],
    release_event: bool,
    invalidated: AtomicBool,
}

impl RouteChangeMonitor {
    /// Subscribe before sampling existing route state. This creates no socket.
    pub fn subscribe() -> Option<Self> {
        Self::register(0)
    }

    fn register(initial_notification: u8) -> Option<Self> {
        // SAFETY: null attributes and name make a private, noninheritable
        // manual-reset event, initially unsignalled.
        let event = unsafe { CreateEventW(ptr::null(), 1, 0, ptr::null()) };
        if event.is_null() {
            return None;
        }
        let mut monitor = Self {
            event,
            subscriptions: [ptr::null_mut(); 3],
            release_event: true,
            invalidated: AtomicBool::new(false),
        };
        let registrations: [Register; 3] = [
            NotifyRouteChange2,
            NotifyIpInterfaceChange,
            NotifyUnicastIpAddressChange,
        ];
        monitor
            .install(|index| {
                let mut handle = ptr::null_mut();
                // SAFETY: the context is a live event, the callback ABI
                // matches the API, and handle is live output storage.
                let result = unsafe {
                    registrations[index](
                        AF_UNSPEC,
                        invalidate,
                        event,
                        initial_notification,
                        &mut handle,
                    )
                };
                (result == 0).then_some(handle)
            })
            .then_some(monitor)
    }

    fn install(&mut self, mut register: impl FnMut(usize) -> Option<*mut c_void>) -> bool {
        for (index, owned) in self.subscriptions.iter_mut().enumerate() {
            let Some(handle) = register(index) else {
                return false;
            };
            if handle.is_null() {
                // A successful call must supply a cancellation handle. Keep
                // the event live if cancellation cannot be established.
                self.release_event = false;
                return false;
            }
            *owned = handle;
        }
        true
    }

    /// Retain the observation only while no event or wait error is visible.
    pub fn is_current(&self) -> bool {
        if self.invalidated.load(Ordering::Acquire) {
            return false;
        }
        // SAFETY: the event is owned for this borrow, with a zero wait timeout.
        if unsafe { WaitForSingleObject(self.event, 0) } != WAIT_TIMEOUT {
            self.invalidated.store(true, Ordering::Release);
            return false;
        }
        !self.invalidated.load(Ordering::Acquire)
    }

    fn shutdown(&mut self) {
        self.shutdown_with(
            |handle| {
                // SAFETY: a successful registration donated this handle.
                // Shutdown occurs from the owner, outside callbacks.
                unsafe { CancelMibChangeNotify2(handle) == 0 }
            },
            |event| {
                // SAFETY: the private event is no longer used by any callback.
                let _ = unsafe { CloseHandle(event) };
            },
        );
    }

    fn shutdown_with(
        &mut self,
        mut cancel: impl FnMut(*mut c_void) -> bool,
        close: impl FnOnce(*mut c_void),
    ) {
        self.invalidated.store(true, Ordering::Release);
        for subscription in &mut self.subscriptions {
            let handle = core::mem::replace(subscription, ptr::null_mut());
            if !handle.is_null() && !cancel(handle) {
                self.release_event = false;
            }
        }
        let event = core::mem::replace(&mut self.event, ptr::null_mut());
        if self.release_event && !event.is_null() {
            close(event);
        }
    }
}

impl Drop for RouteChangeMonitor {
    fn drop(&mut self) {
        self.shutdown();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use core::cell::Cell;
    use core::mem::ManuallyDrop;

    fn mock_monitor() -> ManuallyDrop<RouteChangeMonitor> {
        ManuallyDrop::new(RouteChangeMonitor {
            event: ptr::without_provenance_mut(4),
            subscriptions: [ptr::null_mut(); 3],
            release_event: true,
            invalidated: AtomicBool::new(false),
        })
    }

    #[test]
    fn partial_registration_releases_only_acquired_handles_before_event() {
        let mut monitor = mock_monitor();
        assert!(
            !monitor
                .install(|index| { (index < 2).then(|| ptr::without_provenance_mut(index + 1)) })
        );
        let step = Cell::new(0);
        monitor.shutdown_with(
            |handle| {
                step.set(step.get() + 1);
                assert_eq!(handle.addr(), step.get());
                true
            },
            |event| {
                assert_eq!(step.get(), 2);
                assert_eq!(event.addr(), 4);
                step.set(3);
            },
        );
        assert_eq!(step.get(), 3);
        assert!(!monitor.is_current());
        monitor.shutdown_with(
            |_| panic!("duplicate cancellation"),
            |_| panic!("duplicate close"),
        );
    }

    #[test]
    fn failed_mock_cancellation_keeps_event_and_attempts_remaining_handles() {
        let mut monitor = mock_monitor();
        assert!(monitor.install(|index| Some(ptr::without_provenance_mut(index + 1))));
        let mut attempts = 0;
        monitor.shutdown_with(
            |handle| {
                attempts += 1;
                assert_eq!(handle.addr(), attempts);
                attempts != 2
            },
            |_| panic!("event must outlive the unresolved callback"),
        );
        assert_eq!(attempts, 3);
        assert!(!monitor.release_event);
        assert!(!monitor.is_current());
        monitor.shutdown_with(
            |_| panic!("duplicate cancellation"),
            |_| panic!("duplicate close"),
        );
    }

    #[test]
    fn local_routing_registration_can_cancel_all_native_handles() {
        let mut monitor = RouteChangeMonitor::subscribe().expect("local notifications");
        assert!(monitor.subscriptions.iter().all(|handle| !handle.is_null()));
        monitor.shutdown();
        assert!(monitor.release_event);
        assert!(monitor.subscriptions.iter().all(|handle| handle.is_null()));
    }

    #[test]
    fn native_initial_callback_signals_before_bounded_teardown() {
        let mut monitor = RouteChangeMonitor::register(1).expect("local notifications");
        // SAFETY: this test owns the live event. Initial notification is
        // delivered without changing a route or using a network interface.
        assert_eq!(unsafe { WaitForSingleObject(monitor.event, 2_000) }, 0);
        assert!(!monitor.is_current());
        monitor.shutdown();
        assert!(monitor.release_event);
        assert!(!monitor.is_current());
    }
}
