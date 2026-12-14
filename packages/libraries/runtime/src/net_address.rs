use core::net::{Ipv4Addr, SocketAddr, SocketAddrV4};

use super::{IoBudget, NetError, SocketAddress, TcpListener, TcpStream, UdpSocket};

const MAX_RESOLVER_ENDPOINTS: usize = 32;

/// An ordered snapshot of distinct addresses from the configured host resolver.
/// This does not perform HTTPS/SVCB queries or grant access to any endpoint.
pub struct ResolvedEndpoints {
    addresses: [Option<SocketAddr>; MAX_RESOLVER_ENDPOINTS],
    count: usize,
}

impl ResolvedEndpoints {
    pub fn iter(&self) -> impl Iterator<Item = SocketAddr> + '_ {
        self.addresses[..self.count].iter().copied().flatten()
    }
}

pub fn resolve_ip_endpoints(host: &str, port: u16) -> Result<ResolvedEndpoints, NetError> {
    if host.is_empty() || host.len() > 253 || port == 0 {
        return Err(NetError::InvalidAddress);
    }
    // Preserve a numeric literal, including a numeric IPv6 scope, without DNS.
    if let Ok(numeric) = host.parse::<core::net::IpAddr>() {
        return literal(SocketAddr::new(numeric, port));
    }
    if host.contains(':') {
        if let Ok(scoped) = crate::mrml_format!("[{}]:{}", host, port).parse::<SocketAddr>() {
            return literal(scoped);
        }
        return Err(NetError::InvalidAddress);
    }
    let mut c_name = [0u8; 254];
    c_name[..host.len()].copy_from_slice(host.as_bytes());
    let c_name = core::ffi::CStr::from_bytes_with_nul(&c_name[..=host.len()])
        .map_err(|_| NetError::InvalidAddress)?;
    let mut addresses = [None; MAX_RESOLVER_ENDPOINTS];
    #[cfg(windows)]
    let count = mrml_windows::resolve_ip_endpoints(c_name, port, &mut addresses);
    #[cfg(unix)]
    let count = mrml_linux::resolve_ip_endpoints(c_name, port, &mut addresses);
    Ok(ResolvedEndpoints {
        addresses,
        count: count.ok_or(NetError::ResolveFailed)?,
    })
}

fn literal(address: SocketAddr) -> Result<ResolvedEndpoints, NetError> {
    if matches!(address, SocketAddr::V6(address) if address.ip().to_ipv4_mapped().is_some()) {
        return Err(NetError::InvalidAddress);
    }
    let mut addresses = [None; MAX_RESOLVER_ENDPOINTS];
    addresses[0] = Some(address);
    Ok(ResolvedEndpoints {
        addresses,
        count: 1,
    })
}

impl TcpListener {
    pub fn bind_address(address: SocketAddr) -> Result<Self, NetError> {
        match address {
            SocketAddr::V4(address) => Self::bind(address.ip().octets(), address.port()),
            SocketAddr::V6(address) => Ok(Self {
                native: native::NativeTcpListener::bind_ipv6(address)
                    .ok_or(NetError::BindFailed)?,
            }),
        }
    }
}

impl TcpStream {
    pub fn connect_address(address: SocketAddr) -> Result<Self, NetError> {
        match address {
            SocketAddr::V4(address) => Self::connect(address.ip().octets(), address.port()),
            SocketAddr::V6(address) => Ok(Self {
                budget: None,
                native: native::NativeTcpStream::connect_ipv6(address)
                    .ok_or(NetError::ConnectFailed)?,
            }),
        }
    }

    /// Connect and perform I/O under one externally cancellable time budget.
    pub fn connect_address_bounded(address: SocketAddr, budget: IoBudget) -> Result<Self, NetError> {
        let native = native::NativeTcpStream::connect_address_bounded(address, || budget.poll_millis())
            .ok_or(NetError::ConnectFailed)?;
        Ok(Self { native, budget: Some(budget) })
    }

    /// Transfer an established socket out of its attempt budget.
    pub fn finish_bounded_io(&mut self) -> Result<(), NetError> {
        if self.budget.as_ref().is_some_and(|budget| budget.remaining_millis().is_none())
            || !self.native.restore_blocking()
        {
            return Err(NetError::TimeoutFailed);
        }
        self.budget = None;
        Ok(())
    }

    pub fn peer_ip_address(&self) -> Result<SocketAddr, NetError> {
        if let Some(address) = self.native.peer_ipv6() {
            return Ok(SocketAddr::V6(address));
        }
        self.peer_address().map(v4_address)
    }
}

impl UdpSocket {
    pub fn bind_address(address: SocketAddr) -> Result<Self, NetError> {
        match address {
            SocketAddr::V4(address) => Self::bind(address.ip().octets(), address.port()),
            SocketAddr::V6(address) => Ok(Self {
                native: native::NativeUdpSocket::bind_ipv6(address).ok_or(NetError::BindFailed)?,
                ipv6: true,
            }),
        }
    }

    pub fn receive_address_bounded(
        &self,
        buffer: &mut [u8],
        budget: &IoBudget,
    ) -> Result<(usize, SocketAddr), NetError> {
        if !self.native.wait_readable(|| budget.poll_millis()) {
            return Err(NetError::TimeoutFailed);
        }
        self.set_read_timeout_millis(u64::try_from(budget.poll_millis().ok_or(NetError::TimeoutFailed)?)
            .map_err(|_| NetError::TimeoutFailed)?)?;
        self.receive_from_address(buffer)
    }

    pub fn send_address_bounded(
        &self,
        buffer: &[u8],
        peer: SocketAddr,
        budget: &IoBudget,
    ) -> Result<usize, NetError> {
        let millis = budget.poll_millis().ok_or(NetError::TimeoutFailed)?;
        self.set_write_timeout_millis(millis as u64)?;
        self.send_to_address(buffer, peer)
    }

    pub fn receive_from_address(&self, buffer: &mut [u8]) -> Result<(usize, SocketAddr), NetError> {
        if self.ipv6 {
            return self
                .native
                .receive_from_ipv6(buffer)
                .map(|(amount, address)| (amount, SocketAddr::V6(address)))
                .ok_or(NetError::ReadFailed);
        }
        self.receive_from(buffer)
            .map(|(amount, peer)| (amount, v4_address(peer)))
    }

    pub fn send_to_address(&self, buffer: &[u8], peer: SocketAddr) -> Result<usize, NetError> {
        match (self.ipv6, peer) {
            (true, SocketAddr::V6(address)) => self
                .native
                .send_to_ipv6(buffer, address)
                .ok_or(NetError::WriteFailed),
            (false, SocketAddr::V4(address)) => self.send_to(
                buffer,
                SocketAddress {
                    ip: address.ip().octets(),
                    port: address.port(),
                },
            ),
            _ => Err(NetError::InvalidAddress),
        }
    }
}

fn v4_address(address: SocketAddress) -> SocketAddr {
    SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::from(address.ip), address.port))
}

#[cfg(unix)]
use mrml_linux as native;
#[cfg(windows)]
use mrml_windows as native;

#[cfg(test)]
mod tests {
    use super::*;

    fn addr(text: &str) -> SocketAddr {
        text.parse().unwrap()
    }

    #[test]
    fn literals_keep_their_address_family_and_scope() {
        for (host, expected) in [
            ("::1", "[::1]:443"),
            ("fe80::1%17", "[fe80::1%17]:443"),
            ("127.0.0.1", "127.0.0.1:443"),
        ] {
            let resolved = resolve_ip_endpoints(host, 443).unwrap();
            assert!(resolved.iter().eq([addr(expected)]));
        }
        for host in ["", "::ffff:127.0.0.1", "bad\0example", "[::1]", "::fail!"] {
            assert!(matches!(
                resolve_ip_endpoints(host, 443),
                Err(NetError::InvalidAddress)
            ));
        }
    }

    #[test]
    fn host_resolver_returns_unique_loopback_endpoints() {
        let resolved = resolve_ip_endpoints("localhost", 443).unwrap();
        assert!(resolved.iter().all(|address| address.ip().is_loopback()));
        for (i, address) in resolved.iter().enumerate() {
            assert!(!resolved.iter().take(i).any(|other| address == other));
        }
        assert_ne!(resolved.iter().count(), 0);
    }

    #[test]
    fn ipv6_tcp_loopback_exchanges_bytes_and_keeps_peer_identity() {
        let listener = TcpListener::bind_address(addr("[::1]:0")).unwrap();
        let peer = addr(&crate::mrml_format!(
            "[::1]:{}",
            listener.local_port().unwrap()
        ));
        let mut client = TcpStream::connect_address(peer).unwrap();
        client.set_read_timeout_millis(1000).unwrap();
        assert_eq!(client.peer_ip_address(), Ok(peer));
        assert!(client.peer_address().is_err());
        let mut server = listener.accept().unwrap();
        server.set_read_timeout_millis(1000).unwrap();
        assert!(server.peer_ip_address().unwrap().is_ipv6());
        client.write_all(b"hello").unwrap();
        let mut got = [0u8; 5];
        server.read_exact(&mut got).unwrap();
        assert_eq!(&got, b"hello");
        server.write_all(b"world").unwrap();
        client.read_exact(&mut got).unwrap();
        assert_eq!(&got, b"world");
    }

    #[test]
    fn bounded_tcp_loopback_preserves_both_families_after_promotion() {
        use core::time::Duration;

        for address in [addr("[::1]:0"), addr("127.0.0.1:0")] {
            let listener = TcpListener::bind_address(address).unwrap();
            let endpoint = SocketAddr::new(address.ip(), listener.local_port().unwrap());

            let expired = IoBudget::new(Duration::ZERO);
            assert!(matches!(
                TcpStream::connect_address_bounded(endpoint, expired),
                Err(NetError::ConnectFailed)
            ));

            let budget = IoBudget::new(Duration::from_secs(3));
            let mut client = TcpStream::connect_address_bounded(endpoint, budget.clone()).unwrap();
            let mut server = listener.accept().unwrap();
            server.set_read_timeout_millis(1_000).unwrap();
            assert_eq!(client.peer_ip_address(), Ok(endpoint));
            client.write_all(b"one").unwrap();
            let mut bytes = [0; 3];
            server.read_exact(&mut bytes).unwrap();
            assert_eq!(&bytes, b"one");
            client.finish_bounded_io().unwrap();
            budget.cancel();
            client.set_read_timeout_millis(1_000).unwrap();
            server.write_all(b"two").unwrap();
            client.read_exact(&mut bytes).unwrap();
            assert_eq!(&bytes, b"two");
            drop(client);
            assert_eq!(server.read(&mut bytes), Ok(0));
        }
    }

    #[test]
    fn ipv6_udp_loopback_keeps_peer_and_refuses_wrong_family_without_consuming() {
        let server = UdpSocket::bind_address(addr("[::1]:0")).unwrap();
        let client = UdpSocket::bind_address(addr("[::1]:0")).unwrap();
        server.set_read_timeout_millis(1000).unwrap();
        let to = addr(&crate::mrml_format!(
            "[::1]:{}",
            server.local_port().unwrap()
        ));
        let from = addr(&crate::mrml_format!(
            "[::1]:{}",
            client.local_port().unwrap()
        ));
        assert_eq!(
            client.send_to_address(b"hello", addr("127.0.0.1:9")),
            Err(NetError::InvalidAddress)
        );
        assert_eq!(client.send_to_address(b"hello", to), Ok(5));
        let mut got = [0u8; 8];
        assert_eq!(server.receive_from(&mut got), Err(NetError::InvalidAddress));
        assert_eq!(server.receive_from_address(&mut got), Ok((5, from)));
        assert_eq!(&got[..5], b"hello");
    }
}
