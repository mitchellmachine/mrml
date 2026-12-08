use super::*;
use core::mem::size_of;
use core::net::{Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6};
use core::ptr;

const AF_INET: u16 = 2;
const AF_INET6: u16 = 23;
const IPV6_V6ONLY: i32 = 27;
const SOCK_STREAM: i32 = 1;
const SOCK_DGRAM: i32 = 2;
const IPPROTO_TCP: i32 = 6;
const IPPROTO_UDP: i32 = 17;
const IPPROTO_IPV6: i32 = 41;
const MAX_RESOLVER_NODES: usize = 256;

#[link(name = "ws2_32")]
unsafe extern "system" {
    fn WSASocketW(
        family: i32,
        kind: i32,
        protocol: i32,
        info: *mut c_void,
        group: u32,
        flags: u32,
    ) -> usize;
}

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

fn open_v6(kind: i32, protocol: i32) -> Option<usize> {
    if !initialize_winsock() {
        return None;
    }
    // SAFETY: only the fixed socket types and protocols used below are passed.
    let handle = unsafe {
        WSASocketW(
            i32::from(AF_INET6),
            kind,
            protocol,
            ptr::null_mut(),
            0,
            0x80,
        )
    };
    (!(handle == usize::MAX)).then_some(handle)
}

fn set_v6_only(handle: usize) -> bool {
    let enabled = 1_i32;
    // SAFETY: the caller holds the socket and the value is a live integer.
    unsafe {
        setsockopt(
            handle,
            IPPROTO_IPV6,
            IPV6_V6ONLY,
            (&enabled as *const i32).cast(),
            size_of::<i32>() as i32,
        ) == 0
    }
}

impl NativeTcpStream {
    pub fn connect_ipv6(address: SocketAddrV6) -> Option<Self> {
        let address = SockAddr6::checked(address)?;
        let stream = Self(open_v6(SOCK_STREAM, IPPROTO_TCP)?);
        // SAFETY: stream owns the socket and the address is live for connect.
        (unsafe { connect(stream.0, address.native(), size_of::<SockAddr6>() as i32) } == 0)
            .then_some(stream)
    }

    pub fn peer_ipv6(&self) -> Option<SocketAddrV6> {
        let mut address = SockAddr6::empty();
        let mut length = size_of::<SockAddr6>() as i32;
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
            bind(listener.0, address.native(), size_of::<SockAddr6>() as i32) == 0
                && listen(listener.0, 128) == 0
        })
        .then_some(listener)
    }

    pub fn local_ipv6(&self) -> Option<SocketAddrV6> {
        local_ipv6(self.0)
    }
}

impl NativeUdpSocket {
    pub fn bind_ipv6(address: SocketAddrV6) -> Option<Self> {
        let address = SockAddr6::checked(address)?;
        let socket = Self(open_v6(SOCK_DGRAM, IPPROTO_UDP)?);
        if !set_v6_only(socket.0) {
            return None;
        }
        // SAFETY: the UDP socket and input address remain live for bind.
        (unsafe { bind(socket.0, address.native(), size_of::<SockAddr6>() as i32) } == 0)
            .then_some(socket)
    }

    pub fn local_ipv6(&self) -> Option<SocketAddrV6> {
        local_ipv6(self.0)
    }

    pub fn receive_from_ipv6(&self, buffer: &mut [u8]) -> Option<(usize, SocketAddrV6)> {
        let mut address = SockAddr6::empty();
        let mut length = size_of::<SockAddr6>() as i32;
        // SAFETY: both output buffers are live and writable for their lengths.
        let amount = unsafe {
            recvfrom(
                self.0,
                buffer.as_mut_ptr().cast(),
                buffer.len().min(i32::MAX as usize) as i32,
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
                buffer.len().min(i32::MAX as usize) as i32,
                0,
                address.native(),
                size_of::<SockAddr6>() as i32,
            )
        };
        (amount >= 0).then_some(amount as usize)
    }
}

fn local_ipv6(handle: usize) -> Option<SocketAddrV6> {
    let mut address = SockAddr6::empty();
    let mut length = size_of::<SockAddr6>() as i32;
    // SAFETY: the caller owns the socket and both output buffers are writable.
    if unsafe { getsockname(handle, address.native_mut(), &mut length) } != 0 {
        return None;
    }
    address.decode(length as usize)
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
    if !initialize_winsock() {
        return None;
    }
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
