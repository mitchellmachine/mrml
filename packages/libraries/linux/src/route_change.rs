use core::ffi::c_int;
use core::mem::size_of;
use core::ptr;
use core::sync::atomic::{AtomicBool, Ordering};

use super::cancellable_receive::PollFd;
use super::{bind, close, poll, socket};

const AF_NETLINK: u16 = 16;
const SOCK_DGRAM: c_int = 2;
const SOCK_NONBLOCK: c_int = 0o4000;
const SOCK_CLOEXEC: c_int = 0o2000000;
const NETLINK_ROUTE: c_int = 0;
const RTMGRP_LINK: u32 = 0x01;
const RTMGRP_IPV4_IFADDR: u32 = 0x10;
const RTMGRP_IPV4_ROUTE: u32 = 0x40;
const RTMGRP_IPV6_IFADDR: u32 = 0x100;
const RTMGRP_IPV6_ROUTE: u32 = 0x400;
const POLLIN: i16 = 1;

#[repr(C)]
struct NetlinkAddress {
    family: u16,
    padding: u16,
    port_id: u32,
    groups: u32,
}

const _: () = assert!(size_of::<NetlinkAddress>() == 12);

/// One-shot read-only invalidation from routing notifications in the current
/// Linux network namespace. The descriptor never sends or exposes messages.
pub struct RouteChangeMonitor {
    descriptor: c_int,
    invalidated: AtomicBool,
}

impl RouteChangeMonitor {
    /// Subscribe before sampling existing route state. No IP socket is opened.
    pub fn subscribe() -> Option<Self> {
        // SAFETY: fixed Linux socket constants create a private nonblocking
        // routing-netlink descriptor with close-on-exec set atomically.
        let descriptor = unsafe {
            socket(
                i32::from(AF_NETLINK),
                SOCK_DGRAM | SOCK_NONBLOCK | SOCK_CLOEXEC,
                NETLINK_ROUTE,
            )
        };
        if descriptor < 0 {
            return None;
        }
        let monitor = Self {
            descriptor,
            invalidated: AtomicBool::new(false),
        };
        let address = NetlinkAddress {
            family: AF_NETLINK,
            padding: 0,
            port_id: 0,
            groups: RTMGRP_LINK
                | RTMGRP_IPV4_IFADDR
                | RTMGRP_IPV4_ROUTE
                | RTMGRP_IPV6_IFADDR
                | RTMGRP_IPV6_ROUTE,
        };
        // SAFETY: bind reads the exact initialized sockaddr_nl ABI for this
        // live FD. A zero port ID requests a kernel-assigned port ID.
        let bound = unsafe {
            bind(
                descriptor,
                ptr::from_ref(&address).cast(),
                size_of::<NetlinkAddress>() as u32,
            )
        };
        (bound == 0).then_some(monitor)
    }

    /// Retain the observation only while no readiness or failure is seen.
    /// Any queued message or poll error invalidates permanently.
    pub fn is_current(&self) -> bool {
        if self.invalidated.load(Ordering::Acquire) {
            return false;
        }
        let mut descriptor = PollFd {
            fd: self.descriptor,
            events: POLLIN,
            revents: 0,
        };
        // SAFETY: poll may write a single live pollfd. Timeout zero never
        // waits, and the monitor owns the FD for the lifetime of this call.
        if unsafe { poll(&mut descriptor, 1, 0) } != 0 || descriptor.revents != 0 {
            self.invalidated.store(true, Ordering::Release);
            return false;
        }
        !self.invalidated.load(Ordering::Acquire)
    }
}

impl Drop for RouteChangeMonitor {
    fn drop(&mut self) {
        // SAFETY: this monitor owns the descriptor and closes it once.
        let _ = unsafe { close(self.descriptor) };
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{pipe2, read, write};

    #[test]
    fn readable_monitor_latches_invalidation_without_consuming() {
        let mut descriptors = [-1; 2];
        assert_eq!(
            // SAFETY: pipe2 writes two descriptors to the live pair.
            unsafe { pipe2(descriptors.as_mut_ptr(), SOCK_NONBLOCK | SOCK_CLOEXEC) },
            0
        );
        let monitor = RouteChangeMonitor {
            descriptor: descriptors[0],
            invalidated: AtomicBool::new(false),
        };
        assert!(monitor.is_current());
        let sent = [1_u8];
        // SAFETY: this test owns both pipe ends and each buffer is one byte.
        assert_eq!(unsafe { write(descriptors[1], sent.as_ptr().cast(), 1) }, 1);
        assert!(!monitor.is_current());
        let mut received = [0_u8];
        assert_eq!(
            // SAFETY: the read is bounded by the one-byte output buffer.
            unsafe { read(monitor.descriptor, received.as_mut_ptr().cast(), 1) },
            1
        );
        assert_eq!(received, sent);
        assert!(!monitor.is_current());
        // SAFETY: this test owns the write end and closes it once.
        assert_eq!(unsafe { close(descriptors[1]) }, 0);
    }

    #[test]
    fn can_open_and_close_local_routing_subscription() {
        drop(RouteChangeMonitor::subscribe().expect("local route subscription"));
        drop(RouteChangeMonitor::subscribe().expect("replacement local route subscription"));
    }
}
