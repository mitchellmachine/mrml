use core::fmt;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum NetError {
    InvalidAddress,
    BindFailed,
    ConnectFailed,
    AcceptFailed,
    ReadFailed,
    WriteFailed,
    TimeoutFailed,
    SocketOptionFailed,
    ResolveFailed,
}

impl fmt::Display for NetError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::InvalidAddress => "invalid IPv4 address",
            Self::BindFailed => "failed to bind TCP listener",
            Self::ConnectFailed => "failed to connect TCP stream",
            Self::AcceptFailed => "failed to accept TCP connection",
            Self::ReadFailed => "failed to read TCP stream",
            Self::WriteFailed => "failed to write TCP stream",
            Self::TimeoutFailed => "failed to configure TCP timeout",
            Self::SocketOptionFailed => "failed to configure TCP socket option",
            Self::ResolveFailed => "failed to resolve IPv4 host name",
        })
    }
}

impl core::error::Error for NetError {}

pub struct TcpListener {
    #[cfg(windows)]
    pub(super) native: mrml_windows::NativeTcpListener,
    #[cfg(unix)]
    pub(super) native: mrml_linux::NativeTcpListener,
}

impl TcpListener {
    pub fn bind(ip: [u8; 4], port: u16) -> Result<Self, NetError> {
        #[cfg(windows)]
        let native = mrml_windows::NativeTcpListener::bind(ip, port);
        #[cfg(unix)]
        let native = mrml_linux::NativeTcpListener::bind(ip, port);
        native
            .map(|native| Self { native })
            .ok_or(NetError::BindFailed)
    }

    pub fn local_port(&self) -> Result<u16, NetError> {
        self.native.local_ipv6().map(|address| address.port()).or_else(|| self.native.local_port()).ok_or(NetError::BindFailed)
    }

    pub fn accept(&self) -> Result<TcpStream, NetError> {
        self.native
            .accept()
            .map(|native| TcpStream { native, budget: None })
            .ok_or(NetError::AcceptFailed)
    }
}

const CANCELLATION_POLL_MILLIS: u64 = 20;

/// One owner-local monotonic time budget shared by all parts of an operation.
#[derive(Clone)]
pub struct IoBudget {
    started: crate::Instant,
    duration: core::time::Duration,
    cancelled: crate::Shared<core::sync::atomic::AtomicBool>,
}

impl IoBudget {
    pub fn new(duration: core::time::Duration) -> Self {
        Self {
            started: crate::Instant::now(),
            duration,
            cancelled: crate::Shared::new(core::sync::atomic::AtomicBool::new(false)),
        }
    }

    /// Limit one attempt without extending the original operation or losing cancellation.
    pub fn capped(&self, duration: core::time::Duration) -> Self {
        self.capped_at(self.elapsed(), duration)
    }

    fn capped_at(&self, elapsed: core::time::Duration, duration: core::time::Duration) -> Self {
        Self {
            started: self.started,
            duration: self.duration.min(elapsed.saturating_add(duration)),
            cancelled: self.cancelled.clone(),
        }
    }

    pub fn cancel(&self) {
        self.cancelled.store(true, core::sync::atomic::Ordering::Release);
    }

    pub const fn duration(&self) -> core::time::Duration {
        self.duration
    }

    pub fn elapsed(&self) -> core::time::Duration {
        self.started.elapsed()
    }

    pub fn remaining_millis(&self) -> Option<u64> {
        self.remaining_millis_with(|| self.elapsed())
    }

    fn remaining_millis_with(&self, elapsed: impl FnOnce() -> core::time::Duration) -> Option<u64> {
        if self.cancelled.load(core::sync::atomic::Ordering::Acquire) {
            return None;
        }
        let left = self.duration.checked_sub(elapsed())?;
        if left.is_zero() {
            return None;
        }
        Some(left.as_nanos().div_ceil(1_000_000).min(u64::MAX as u128) as u64)
    }

    pub(super) fn poll_millis(&self) -> Option<i32> {
        Some(self.remaining_millis()?.min(CANCELLATION_POLL_MILLIS) as i32)
    }
}

pub struct TcpStream {
    pub(super) budget: Option<IoBudget>,
    #[cfg(windows)]
    pub(super) native: mrml_windows::NativeTcpStream,
    #[cfg(unix)]
    pub(super) native: mrml_linux::NativeTcpStream,
}

#[cfg(target_os = "linux")]
pub struct UnixStream {
    native: mrml_linux::NativeUnixStream,
}

#[cfg(target_os = "linux")]
impl UnixStream {
    pub fn connect(path: &str) -> Result<Self, NetError> {
        mrml_linux::NativeUnixStream::connect_path(path.as_bytes())
            .map(|native| Self { native })
            .ok_or(NetError::ConnectFailed)
    }

    pub fn peer_credentials(&self) -> Result<(u32, u32), NetError> {
        self.native
            .peer_credentials()
            .ok_or(NetError::ConnectFailed)
    }

    pub fn read_exact(&mut self, mut buffer: &mut [u8]) -> Result<(), NetError> {
        while !buffer.is_empty() {
            let read = self.native.read(buffer).ok_or(NetError::ReadFailed)?;
            if read == 0 {
                return Err(NetError::ReadFailed);
            }
            buffer = &mut buffer[read..];
        }
        Ok(())
    }

    pub fn write_all(&mut self, mut buffer: &[u8]) -> Result<(), NetError> {
        while !buffer.is_empty() {
            let written = self.native.write(buffer).ok_or(NetError::WriteFailed)?;
            if written == 0 {
                return Err(NetError::WriteFailed);
            }
            buffer = &buffer[written..];
        }
        Ok(())
    }

    pub fn set_read_timeout_millis(&self, milliseconds: u64) -> Result<(), NetError> {
        self.native
            .set_timeout_millis(true, milliseconds)
            .then_some(())
            .ok_or(NetError::TimeoutFailed)
    }

    pub fn set_write_timeout_millis(&self, milliseconds: u64) -> Result<(), NetError> {
        self.native
            .set_timeout_millis(false, milliseconds)
            .then_some(())
            .ok_or(NetError::TimeoutFailed)
    }

}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SocketAddress {
    pub ip: [u8; 4],
    pub port: u16,
}

pub struct UdpSocket {
    pub(super) ipv6: bool,
    #[cfg(windows)]
    pub(super) native: mrml_windows::NativeUdpSocket,
    #[cfg(unix)]
    pub(super) native: mrml_linux::NativeUdpSocket,
}

impl UdpSocket {
    pub fn bind(ip: [u8; 4], port: u16) -> Result<Self, NetError> {
        #[cfg(windows)]
        let native = mrml_windows::NativeUdpSocket::bind(ip, port);
        #[cfg(unix)]
        let native = mrml_linux::NativeUdpSocket::bind(ip, port);
        native
            .map(|native| Self { native, ipv6: false })
            .ok_or(NetError::BindFailed)
    }

    pub fn local_port(&self) -> Result<u16, NetError> {
        if self.ipv6 {
            return self.native.local_ipv6().map(|address| address.port()).ok_or(NetError::BindFailed);
        }
        self.native.local_port().ok_or(NetError::BindFailed)
    }

    pub fn receive_from(&self, buffer: &mut [u8]) -> Result<(usize, SocketAddress), NetError> {
        if self.ipv6 { return Err(NetError::InvalidAddress); }
        self.native
            .receive_from(buffer)
            .map(|(amount, ip, port)| (amount, SocketAddress { ip, port }))
            .ok_or(NetError::ReadFailed)
    }

    pub fn send_to(&self, buffer: &[u8], peer: SocketAddress) -> Result<usize, NetError> {
        if self.ipv6 { return Err(NetError::InvalidAddress); }
        self.native
            .send_to(buffer, peer.ip, peer.port)
            .ok_or(NetError::WriteFailed)
    }

    pub fn set_read_timeout_millis(&self, milliseconds: u64) -> Result<(), NetError> {
        self.native
            .set_timeout_millis(true, milliseconds)
            .then_some(())
            .ok_or(NetError::TimeoutFailed)
    }

    pub fn set_write_timeout_millis(&self, milliseconds: u64) -> Result<(), NetError> {
        self.native
            .set_timeout_millis(false, milliseconds)
            .then_some(())
            .ok_or(NetError::TimeoutFailed)
    }
}

impl TcpStream {
    /// Resolve a host once so callers can validate the exact IPv4 endpoint before connecting.
    pub fn resolve_host(host: &str) -> Result<[u8; 4], NetError> {
        let mut name = crate::Vector::new();
        name.try_extend_from_slice(host.as_bytes())
            .map_err(|_| NetError::ResolveFailed)?;
        name.push(0);
        #[cfg(windows)]
        let ip = mrml_windows::resolve_ipv4(&name);
        #[cfg(unix)]
        let ip = mrml_linux::resolve_ipv4(&name);
        ip.ok_or(NetError::ResolveFailed)
    }

    pub fn connect_host(host: &str, port: u16) -> Result<Self, NetError> {
        Self::connect(Self::resolve_host(host)?, port)
    }
    pub fn connect(ip: [u8; 4], port: u16) -> Result<Self, NetError> {
        #[cfg(windows)]
        let native = mrml_windows::NativeTcpStream::connect(ip, port);
        #[cfg(unix)]
        let native = mrml_linux::NativeTcpStream::connect(ip, port);
        native
            .map(|native| Self { native, budget: None })
            .ok_or(NetError::ConnectFailed)
    }

    pub fn read(&mut self, buffer: &mut [u8]) -> Result<usize, NetError> {
        match &self.budget {
            Some(budget) => self.native.read_bounded(buffer, || budget.poll_millis()),
            None => self.native.read(buffer),
        }
        .ok_or(NetError::ReadFailed)
    }

    pub fn read_exact(&mut self, mut buffer: &mut [u8]) -> Result<(), NetError> {
        while !buffer.is_empty() {
            let read = self.read(buffer)?;
            if read == 0 {
                return Err(NetError::ReadFailed);
            }
            buffer = &mut buffer[read..];
        }
        Ok(())
    }

    pub fn write_all(&mut self, mut buffer: &[u8]) -> Result<(), NetError> {
        while !buffer.is_empty() {
            let written = match &self.budget {
                Some(budget) => self.native.write_bounded(buffer, || budget.poll_millis()),
                None => self.native.write(buffer),
            }
            .ok_or(NetError::WriteFailed)?;
            if written == 0 {
                return Err(NetError::WriteFailed);
            }
            buffer = &buffer[written..];
        }
        Ok(())
    }

    /// Check whether a transferred stream still uses this operation's
    /// cancellation signal and a deadline no later than its deadline.
    pub fn is_bounded_by(&self, operation: &IoBudget) -> bool {
        self.budget.as_ref().is_some_and(|budget| {
            core::ptr::eq(&*budget.cancelled, &*operation.cancelled)
                && budget.duration <= operation.duration
                && budget.remaining_millis().is_some()
        })
    }

    pub fn peer_address(&self) -> Result<SocketAddress, NetError> {
        self.native
            .peer_address()
            .map(|(ip, port)| SocketAddress { ip, port })
            .ok_or(NetError::InvalidAddress)
    }

    pub fn set_read_timeout_millis(&self, milliseconds: u64) -> Result<(), NetError> {
        self.native
            .set_timeout_millis(true, milliseconds)
            .then_some(())
            .ok_or(NetError::TimeoutFailed)
    }

    pub fn set_write_timeout_millis(&self, milliseconds: u64) -> Result<(), NetError> {
        self.native
            .set_timeout_millis(false, milliseconds)
            .then_some(())
            .ok_or(NetError::TimeoutFailed)
    }

    pub fn set_no_delay(&self, enabled: bool) -> Result<(), NetError> {
        self.native
            .set_no_delay(enabled)
            .then_some(())
            .ok_or(NetError::SocketOptionFailed)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn transport_pending_polls_keep_the_budget_spent_on_dns() {
        use core::{cell::Cell, task::Poll, time::Duration};

        for (completed_at, expected) in [(99, Some(())), (100, None)] {
            let clock = Cell::new(Duration::ZERO);
            let operation = IoBudget::new(Duration::from_millis(100));
            let discovery = operation.clone();
            assert_eq!(discovery.remaining_millis_with(|| clock.get()), Some(100));

            // DNS returns at 60 ms. The transport's longer per-attempt allowance
            // cannot replenish the 60 ms spent on discovery.
            clock.set(Duration::from_millis(60));
            assert_eq!(discovery.remaining_millis_with(|| clock.get()), Some(40));
            let transport = operation.capped_at(clock.get(), Duration::from_secs(3));
            assert_eq!(transport.duration(), operation.duration());
            assert_eq!(transport.started, operation.started);

            let mut steps = [
                (60, Poll::Pending),
                (80, Poll::Pending),
                (95, Poll::Pending),
                (completed_at, Poll::Ready(())),
            ]
            .into_iter();
            let mut remaining = [40, 20, 5].into_iter();
            let result = loop {
                let (at, progress) = steps.next().unwrap();
                clock.set(Duration::from_millis(at));
                let Some(left) = transport.remaining_millis_with(|| clock.get()) else {
                    break None;
                };
                match progress {
                    Poll::Pending => assert_eq!(left, remaining.next().unwrap()),
                    Poll::Ready(result) => {
                        assert_eq!(left, 1);
                        break Some(result);
                    }
                }
            };
            assert_eq!(result, expected);
            assert!(remaining.next().is_none());
        }
    }

    #[test]
    fn cancelled_transport_stops_before_reading_the_clock() {
        use core::{cell::Cell, time::Duration};

        let timeout = Duration::from_millis(100);
        let elapsed = Cell::new(Duration::from_millis(25));
        let operation = IoBudget::new(timeout);
        let transport = operation.capped_at(elapsed.get(), timeout);
        let uncancelled = IoBudget::new(timeout);

        assert_eq!(transport.remaining_millis_with(|| elapsed.get()), Some(75));
        assert_eq!(uncancelled.remaining_millis_with(|| elapsed.get()), Some(75));
        operation.cancel();
        assert_eq!(
            transport.remaining_millis_with(|| panic!("cancelled poll sampled the clock")),
            None
        );
        assert_eq!(uncancelled.remaining_millis_with(|| elapsed.get()), Some(75));

        elapsed.set(timeout);
        let clock_read = Cell::new(false);
        assert_eq!(
            uncancelled.remaining_millis_with(|| {
                clock_read.set(true);
                elapsed.get()
            }),
            None
        );
        assert!(clock_read.get());
    }

    #[test]
    fn early_completion_leaves_a_later_operation_with_its_own_budget() {
        use core::time::Duration;

        let timeout = Duration::from_millis(100);
        let first = IoBudget::new(timeout);
        let first_finished_at = Duration::from_millis(25);
        let synthetic_reply = 42;
        assert_eq!(
            first.remaining_millis_with(|| first_finished_at).map(|_| synthetic_reply),
            Some(42)
        );
        // Finishing the first operation cancels any workers still using its budget.
        first.cancel();

        let second_started_at = Duration::from_millis(95);
        let second = IoBudget::new(timeout);
        assert_eq!(second.remaining_millis_with(|| Duration::ZERO), Some(100));

        // The first operation's original deadline leaves the second with 95 ms.
        let now = timeout;
        assert_eq!(first.remaining_millis_with(|| now), None);
        assert_eq!(
            second.remaining_millis_with(|| now - second_started_at),
            Some(95)
        );
    }

    #[test]
    fn loopback_listener_exchanges_bytes() {
        let listener = TcpListener::bind([127, 0, 0, 1], 0).unwrap();
        let port = listener.local_port().unwrap();
        assert!(
            crate::spawn_detached(move || {
                let mut stream = listener.accept().unwrap();
                let peer = stream.peer_address().unwrap();
                assert_eq!(peer.ip, [127, 0, 0, 1]);
                assert_ne!(peer.port, 0);
                let mut request = [0u8; 5];
                stream.read_exact(&mut request).unwrap();
                assert_eq!(&request, b"hello");
                stream.write_all(b"world").unwrap();
            })
            .is_ok()
        );
        let mut stream = TcpStream::connect([127, 0, 0, 1], port).unwrap();
        assert_eq!(
            stream.peer_address().unwrap(),
            SocketAddress {
                ip: [127, 0, 0, 1],
                port
            }
        );
        stream.set_no_delay(true).unwrap();
        stream.set_no_delay(false).unwrap();
        stream.set_no_delay(true).unwrap();
        stream.set_read_timeout_millis(1000).unwrap();
        stream.set_write_timeout_millis(1000).unwrap();
        stream.write_all(b"hello").unwrap();
        let mut response = [0u8; 5];
        stream.read_exact(&mut response).unwrap();
        assert_eq!(&response, b"world");
    }

    #[test]
    fn resolves_localhost() {
        assert!(TcpStream::resolve_host("localhost").is_ok());
    }

    #[test]
    fn loopback_udp_preserves_datagram_and_peer_identity() {
        let server = UdpSocket::bind([127, 0, 0, 1], 0).unwrap();
        let client = UdpSocket::bind([127, 0, 0, 1], 0).unwrap();
        let server_port = server.local_port().unwrap();
        let client_port = client.local_port().unwrap();
        assert_eq!(
            client
                .send_to(
                    b"quic",
                    SocketAddress {
                        ip: [127, 0, 0, 1],
                        port: server_port,
                    },
                )
                .unwrap(),
            4
        );
        let mut input = [0u8; 16];
        let (amount, peer) = server.receive_from(&mut input).unwrap();
        assert_eq!(&input[..amount], b"quic");
        assert_eq!(peer.ip, [127, 0, 0, 1]);
        assert_eq!(peer.port, client_port);
    }
}
