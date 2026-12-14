use core::net::SocketAddr;

use mrml_runtime::{IoBudget, NetError, Shared, TcpStream, UdpSocket};
use mrml_tls::{QuicAlpn, TlsClientStream, TlsError};

use crate::{QuicClientConnection, QuicConnection, QuicError, QuicVersion};

/// Which already-admitted endpoint use is being requested.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DirectSocketPurpose {
    Resolver,
    Destination,
}

/// Supplies newly owned sockets within one admitted network generation.
/// Check authority for the exact purpose and endpoint on every open. Retire
/// this provider when that generation or the underlying authority changes.
/// The client does not derive interface or route authority from socket names.
pub trait DirectSocketProvider: Send + Sync {
    fn is_current(&self) -> bool;

    /// Return a newly connected stream opened within the supplied budget.
    fn connect_tcp(
        &self,
        purpose: DirectSocketPurpose,
        endpoint: SocketAddr,
        budget: IoBudget,
    ) -> Result<TcpStream, NetError>;

    /// Return a new concretely bound, unconnected datagram socket.
    fn bind_udp(
        &self,
        purpose: DirectSocketPurpose,
        endpoint: SocketAddr,
        budget: &IoBudget,
    ) -> Result<UdpSocket, NetError>;
}

#[derive(Clone)]
pub(crate) enum SocketRoute {
    Runtime,
    Owner(Shared<dyn DirectSocketProvider>),
}

impl SocketRoute {
    pub(crate) fn is_current(&self) -> bool {
        match self {
            Self::Runtime => true,
            Self::Owner(owner) => owner.is_current(),
        }
    }

    pub(crate) fn tls(
        &self,
        purpose: DirectSocketPurpose,
        host: &str,
        endpoint: SocketAddr,
        protocols: &[&str],
        budget: IoBudget,
        connected: impl FnOnce(),
    ) -> Result<TlsClientStream, TlsError> {
        let result = match self {
            Self::Runtime => TlsClientStream::connect_endpoint_bounded_with_progress(
                host, endpoint, protocols, budget, connected,
            ),
            Self::Owner(owner) => {
                if !owner.is_current() || budget.remaining_millis().is_none() {
                    return Err(TlsError::Io);
                }
                let stream = owner
                    .connect_tcp(purpose, endpoint, budget.clone())
                    .map_err(|_| TlsError::Io)?;
                if !owner.is_current() {
                    return Err(TlsError::Io);
                }
                TlsClientStream::authenticate_bounded_stream(
                    host, endpoint, protocols, stream, &budget, connected,
                )
            }
        }?;
        self.is_current().then_some(result).ok_or(TlsError::Io)
    }

    pub(crate) fn quic(
        &self,
        purpose: DirectSocketPurpose,
        host: &str,
        endpoint: SocketAddr,
        version: QuicVersion,
        protocol: QuicAlpn,
        budget: IoBudget,
    ) -> Result<QuicConnection, QuicError> {
        let result = match self {
            Self::Runtime => QuicClientConnection::connect_endpoint_bounded(
                host, endpoint, version, protocol, budget,
            ),
            Self::Owner(owner) => {
                if !owner.is_current() || budget.remaining_millis().is_none() {
                    return Err(QuicError::SocketBind);
                }
                let socket = owner
                    .bind_udp(purpose, endpoint, &budget)
                    .map_err(|_| QuicError::SocketBind)?;
                if !owner.is_current() {
                    return Err(QuicError::SocketBind);
                }
                QuicClientConnection::connect_endpoint_on_socket(
                    host, endpoint, version, protocol, budget, socket,
                )
            }
        }?;
        self.is_current()
            .then_some(result)
            .ok_or(QuicError::SocketBind)
    }
}
