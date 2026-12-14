use super::*;
use core::mem::size_of;
use core::net::{Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6};
use core::ptr;

const AF_INET: u16 = 2;
const AF_INET6: u16 = 10;
const IPV6_V6ONLY: i32 = 26;
const SOCK_STREAM: i32 = 1;
const SOCK_DGRAM: i32 = 2;
const IPPROTO_TCP: i32 = 6;
const IPPROTO_UDP: i32 = 17;
const IPPROTO_IPV6: i32 = 41;
const MAX_RESOLVER_NODES: usize = 256;

// Native sockaddr_in6: scope ID is native endian; the port is network endian.
#[repr(C)]
struct SockAddr6 {
    family: u16,
    port: [u8; 2],
    flowinfo: u32,
    address: [u8; 16],
    scope_id: u32,
}

const _: () = assert!(size_of::<SockAddr6>() == 28);
const _: () = assert!(size_of::<SockAddr>() == 16);

impl SockAddr6 {
    fn new(address: SocketAddrV6) -> Self {
        Self {
            family: AF_INET6,
            port: address.port().to_be_bytes(),
            flowinfo: address.flowinfo().to_be(),
            address: address.ip().octets(),
            scope_id: address.scope_id(),
        }
    }

    fn empty() -> Self {
        Self::new(SocketAddrV6::new(Ipv6Addr::UNSPECIFIED, 0, 0, 0))
    }

    fn native(&self) -> *const SockAddr {
        ptr::from_ref(self).cast()
    }

    fn native_mut(&mut self) -> *mut SockAddr {
        ptr::from_mut(self).cast()
    }

    fn checked(address: SocketAddrV6) -> Option<Self> {
        (address.ip().to_ipv4_mapped().is_none()).then(|| Self::new(address))
    }

    fn decode(&self, length: usize) -> Option<SocketAddrV6> {
        let ip = Ipv6Addr::from(self.address);
        (length == size_of::<Self>() && self.family == AF_INET6 && ip.to_ipv4_mapped().is_none())
            .then(|| {
                SocketAddrV6::new(
                    ip,
                    u16::from_be_bytes(self.port),
                    u32::from_be(self.flowinfo),
                    self.scope_id,
                )
            })
    }
}

fn open_v6(kind: i32, protocol: i32) -> Option<c_int> {
    // SAFETY: only the fixed socket types and protocols used below are passed.
    let handle = unsafe { socket(i32::from(AF_INET6), kind | 0o2000000, protocol) };
    (!(handle < 0)).then_some(handle)
}

fn set_v6_only(handle: c_int) -> bool {
    let enabled = 1_i32;
    // SAFETY: the caller holds the socket and the value is a live integer.
    unsafe {
        setsockopt(
            handle,
            IPPROTO_IPV6,
            IPV6_V6ONLY,
            (&enabled as *const i32).cast(),
            size_of::<i32>() as u32,
        ) == 0
    }
}

fn errno() -> c_int {
    // SAFETY: libc provides the live thread-local errno slot.
    unsafe { *__errno_location() }
}

fn wait_ready(
    socket_handle: c_int,
    reading: bool,
    wait: &mut impl FnMut() -> Option<i32>,
) -> Option<()> {
    loop {
        let mut socket = crate::cancellable_receive::PollFd {
            fd: socket_handle,
            events: if reading { 1 } else { 4 },
            revents: 0,
        };
        // SAFETY: one initialized pollfd remains writable during this finite poll.
        let result = unsafe { poll(&mut socket, 1, wait()?.max(1)) };
        if result > 0 {
            wait()?;
            return (socket.revents & 0x20 == 0).then_some(());
        }
        if result < 0 && errno() != 4 {
            return None;
        }
    }
}

impl NativeTcpStream {
    pub fn connect_address_bounded(
        address: SocketAddr,
        mut wait: impl FnMut() -> Option<i32>,
    ) -> Option<Self> {
        let (stream, result) = match address {
            SocketAddr::V4(address) => {
                // SAFETY: fixed IPv4 TCP flags request a nonblocking, close-on-exec descriptor.
                let fd = unsafe {
                    socket(i32::from(AF_INET), SOCK_STREAM | 0o2004000, IPPROTO_TCP)
                };
                if fd < 0 {
                    return None;
                }
                let stream = Self(fd);
                wait()?;
                let address = socket_address(address.ip().octets(), address.port());
                // SAFETY: the owned descriptor and typed IPv4 address remain live.
                let result = unsafe { connect(fd, &address, size_of::<SockAddr>() as u32) };
                (stream, result)
            }
            SocketAddr::V6(address) => {
                let address = SockAddr6::checked(address)?;
                let stream = Self(open_v6(SOCK_STREAM | 0o4000, IPPROTO_TCP)?);
                wait()?;
                // SAFETY: the owned descriptor and typed IPv6 address remain live.
                let result = unsafe {
                    connect(stream.0, address.native(), size_of::<SockAddr6>() as u32)
                };
                (stream, result)
            }
        };
        if result != 0 {
            // EINPROGRESS means the nonblocking connection is still pending.
            if errno() != 115 {
                return None;
            }
            wait_ready(stream.0, false, &mut wait)?;
            let mut error = 0i32;
            let mut len = size_of::<i32>() as u32;
            // SAFETY: the owned socket and writable exact-sized SO_ERROR outputs remain live.
            if unsafe { getsockopt(stream.0, 1, 4, (&mut error as *mut i32).cast(), &mut len) } != 0
                || len != size_of::<i32>() as u32
                || error != 0
            {
                return None;
            }
        }
        wait()?;
        Some(stream)
    }

    pub fn read_bounded(
        &mut self,
        output: &mut [u8],
        mut wait: impl FnMut() -> Option<i32>,
    ) -> Option<usize> {
        loop {
            wait_ready(self.0, true, &mut wait)?;
            if let Some(read) = self.read(output) {
                return Some(read);
            }
            if !matches!(errno(), 4 | 11) {
                return None;
            }
        }
    }

    pub fn write_bounded(
        &mut self,
        input: &[u8],
        mut wait: impl FnMut() -> Option<i32>,
    ) -> Option<usize> {
        loop {
            wait_ready(self.0, false, &mut wait)?;
            // SAFETY: the owned connected socket and slice are live. MSG_NOSIGNAL keeps peer close local.
            let written = unsafe {
                sendto(
                    self.0,
                    input.as_ptr().cast(),
                    input.len(),
                    0x4000,
                    ptr::null(),
                    0,
                )
            };
            if written >= 0 {
                return Some(written as usize);
            }
            if !matches!(errno(), 4 | 11) {
                return None;
            }
        }
    }

    pub fn restore_blocking(&self) -> bool {
        // SAFETY: this descriptor remains owned, and F_GETFL takes no third argument.
        let flags = unsafe { fcntl(self.0, 3) };
        if flags < 0 {
            return false;
        }
        // SAFETY: F_SETFL takes a c_int. Clear O_NONBLOCK while retaining other flags.
        (unsafe { fcntl(self.0, 4, flags & !0o4000) }) == 0
    }

    pub fn connect_ipv6(address: SocketAddrV6) -> Option<Self> {
        let address = SockAddr6::checked(address)?;
        let stream = Self(open_v6(SOCK_STREAM, IPPROTO_TCP)?);
        // SAFETY: stream owns the socket and the address is live for connect.
        (unsafe { connect(stream.0, address.native(), size_of::<SockAddr6>() as u32) } == 0)
            .then_some(stream)
    }

    pub fn local_ip_address(&self) -> Option<SocketAddr> {
        local_ip_address(self.0)
    }

    pub fn peer_ipv6(&self) -> Option<SocketAddrV6> {
        let mut address = SockAddr6::empty();
        let mut length = size_of::<SockAddr6>() as u32;
        // SAFETY: the output buffer and length remain writable for this call.
        if unsafe { getpeername(self.0, address.native_mut(), &mut length) } != 0 {
            return None;
        }
        address.decode(length as usize)
    }
}

impl NativeTcpListener {
    pub fn bind_ipv6(address: SocketAddrV6) -> Option<Self> {
        let address = SockAddr6::checked(address)?;
        let listener = Self(open_v6(SOCK_STREAM, IPPROTO_TCP)?);
        if !set_v6_only(listener.0) {
            return None;
        }
        // SAFETY: the listener owns the socket and the address stays live.
        (unsafe {
            bind(listener.0, address.native(), size_of::<SockAddr6>() as u32) == 0
                && listen(listener.0, 128) == 0
        })
        .then_some(listener)
    }

    pub fn local_ipv6(&self) -> Option<SocketAddrV6> {
        local_ipv6(self.0)
    }
}

impl NativeUdpSocket {
    pub fn wait_readable(&self, mut wait: impl FnMut() -> Option<i32>) -> bool {
        wait_ready(self.0, true, &mut wait).is_some()
    }

    pub fn bind_ipv6(address: SocketAddrV6) -> Option<Self> {
        let address = SockAddr6::checked(address)?;
        let socket = Self(open_v6(SOCK_DGRAM, IPPROTO_UDP)?);
        if !set_v6_only(socket.0) {
            return None;
        }
        // SAFETY: the UDP socket and input address remain live for bind.
        (unsafe { bind(socket.0, address.native(), size_of::<SockAddr6>() as u32) } == 0)
            .then_some(socket)
    }

    pub fn local_ipv6(&self) -> Option<SocketAddrV6> {
        local_ipv6(self.0)
    }

    pub fn local_ip_address(&self) -> Option<SocketAddr> {
        local_ip_address(self.0)
    }

    pub fn receive_from_ipv6(&self, buffer: &mut [u8]) -> Option<(usize, SocketAddrV6)> {
        let mut address = SockAddr6::empty();
        let mut length = size_of::<SockAddr6>() as u32;
        // SAFETY: both output buffers are live and writable for their lengths.
        let amount = unsafe {
            recvfrom(
                self.0,
                buffer.as_mut_ptr().cast(),
                buffer.len(),
                0,
                address.native_mut(),
                &mut length,
            )
        };
        (amount >= 0 && (amount as usize) <= buffer.len())
            .then_some((amount as usize, address.decode(length as usize)?))
    }

    pub fn send_to_ipv6(&self, buffer: &[u8], address: SocketAddrV6) -> Option<usize> {
        let address = SockAddr6::checked(address)?;
        // SAFETY: the datagram and socket address stay live through sendto.
        let amount = unsafe {
            sendto(
                self.0,
                buffer.as_ptr().cast(),
                buffer.len(),
                0,
                address.native(),
                size_of::<SockAddr6>() as u32,
            )
        };
        (amount >= 0).then_some(amount as usize)
    }
}

fn local_ipv6(handle: c_int) -> Option<SocketAddrV6> {
    match local_ip_address(handle)? {
        SocketAddr::V6(address) => Some(address),
        SocketAddr::V4(_) => None,
    }
}

fn local_ip_address(handle: c_int) -> Option<SocketAddr> {
    let mut address = SockAddr6::empty();
    let mut length = size_of::<SockAddr6>() as u32;
    // SAFETY: the caller owns the socket. The initialized sockaddr storage
    // and its length stay writable for the native IPv4 or IPv6 output.
    if unsafe { getsockname(handle, address.native_mut(), &mut length) } != 0 {
        return None;
    }
    if address.family == AF_INET && length as usize == size_of::<SockAddr>() {
        // The IPv4 address occupies bytes 4-7, the same offset as flowinfo
        // in sockaddr_in6. Reading the stored bytes preserves network order.
        return Some(SocketAddr::V4(SocketAddrV4::new(
            Ipv4Addr::from(address.flowinfo.to_ne_bytes()),
            u16::from_be_bytes(address.port),
        )));
    }
    address.decode(length as usize).map(SocketAddr::V6)
}

struct Resolved(*mut AddrInfo);

impl Drop for Resolved {
    fn drop(&mut self) {
        // SAFETY: this guard owns exactly one non-null getaddrinfo result.
        unsafe { freeaddrinfo(self.0) }
    }
}

/// Read the host resolver's ordered IPv4 and IPv6 answers without truncation.
pub fn resolve_ip_endpoints(
    host: &CStr,
    port: u16,
    output: &mut [Option<SocketAddr>],
) -> Option<usize> {
    output.fill(None);
    let hints = AddrInfo {
        flags: 0,
        family: 0,
        socket_type: SOCK_STREAM,
        protocol: IPPROTO_TCP,
        address_length: 0,
        address: ptr::null_mut(),
        canonical_name: ptr::null_mut(),
        next: ptr::null_mut(),
    };
    let mut result = ptr::null_mut();
    // SAFETY: all arguments follow getaddrinfo's ABI; the C string lives for the call.
    if unsafe { getaddrinfo(host.as_ptr(), ptr::null(), &hints, &mut result) } != 0
        || result.is_null()
    {
        return None;
    }
    let results = Resolved(result);
    let mut cursor = results.0;
    let mut count = 0;
    for _ in 0..MAX_RESOLVER_NODES {
        // SAFETY: only the OS-owned linked list is followed while its guard lives.
        let Some(item) = (unsafe { cursor.as_ref() }) else {
            return (count != 0).then_some(count);
        };
        cursor = item.next;
        if item.address.is_null() {
            continue;
        }
        let endpoint = match (item.family, item.address_length as usize) {
            (family, len) if family == i32::from(AF_INET) && len == size_of::<SockAddr>() => {
                // SAFETY: the OS declared a live sockaddr_in with its exact length.
                let address = unsafe { &*item.address };
                (address.family == AF_INET).then(|| {
                    SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::from(address.address), port))
                })
            }
            (family, len) if family == i32::from(AF_INET6) && len == size_of::<SockAddr6>() => {
                // SAFETY: the OS declared a live sockaddr_in6 with its exact length.
                let address = unsafe { &*item.address.cast::<SockAddr6>() };
                address.decode(len).map(|mut address| {
                    address.set_port(port);
                    SocketAddr::V6(address)
                })
            }
            _ => None,
        };
        if let Some(endpoint) = endpoint {
            if output[..count].contains(&Some(endpoint)) {
                continue;
            }
            if count == output.len() {
                output.fill(None);
                return None;
            }
            output[count] = Some(endpoint);
            count += 1;
        }
    }
    if cursor.is_null() && count != 0 {
        return Some(count);
    }
    output.fill(None);
    None
}
