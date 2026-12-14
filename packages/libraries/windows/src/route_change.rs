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
        for (register, owned) in registrations.into_iter().zip(&mut monitor.subscriptions) {
            let mut handle = ptr::null_mut();
            // SAFETY: the context is a live event, the callback ABI exactly
            // matches the selected API, and handle is live output storage.
            let result = unsafe {
                register(
                    AF_UNSPEC,
                    invalidate,
                    event,
                    initial_notification,
                    &mut handle,
                )
            };
            if result != 0 {
                return None;
            }
            if handle.is_null() {
                // A successful call must supply a cancellation handle. Keep
                // the event live if cancellation cannot be established.
                monitor.release_event = false;
                return None;
            }
            *owned = handle;
        }
        Some(monitor)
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

    fn cancel(&mut self) {
        for subscription in &mut self.subscriptions {
            if !subscription.is_null() {
                let handle = core::mem::replace(subscription, ptr::null_mut());
                // SAFETY: each successful registration donated one handle.
                // Cancellation occurs from the owner, outside callbacks.
                if unsafe { CancelMibChangeNotify2(handle) } != 0 {
                    self.release_event = false;
                }
            }
        }
    }
}

impl Drop for RouteChangeMonitor {
    fn drop(&mut self) {
        self.cancel();
        if self.release_event {
            // SAFETY: the private event is no longer used by any callback.
            let _ = unsafe { CloseHandle(self.event) };
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn local_routing_registration_can_cancel_all_native_handles() {
        let mut monitor = RouteChangeMonitor::subscribe().expect("local notifications");
        assert!(monitor.subscriptions.iter().all(|handle| !handle.is_null()));
        monitor.cancel();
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
        monitor.cancel();
        assert!(monitor.release_event);
        assert!(!monitor.is_current());
    }
}
