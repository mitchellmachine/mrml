use core::net::SocketAddr;
use core::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use core::time::Duration;

use mrml_runtime::{Instant, Sender, Shared, UdpSocket, Vector, blocking_channel, spawn_joinable};
use mrml_tls::{QuicAlpn, TlsServerConfig};

use crate::dns::{DnsQuestion, DoqResolver, EncryptedResolver, RecordType};
use crate::happy_eyeballs::{
    DirectNetworkOwner, DirectNetworkSnapshot, DirectResponse, DirectRoutePolicy, DirectTransport,
    Nat64Prefix, PathTransport, SelectedSource,
};
use crate::{
    Client, Http3ServerConnection, QuicConnectionHandle, QuicEndpointRoute, QuicError, QuicFrame,
    QuicServerEndpoint, QuicServerListener, QuicStreamAssembler, Url,
};

const LOOPBACK: [u8; 4] = [127, 0, 0, 1];
const SESSION_COUNT: usize = 3;
const RESOLVER_LIMIT: Duration = Duration::from_secs(8);

enum SessionEvent {
    Established(QuicConnectionHandle),
    Finished(QuicConnectionHandle, Result<RecordType, QuicError>),
}

struct LoopbackResolver {
    origin: Url,
    service_port: u16,
    started: Instant,
    address_sessions_closed: AtomicUsize,
    stop: AtomicBool,
}

impl LoopbackResolver {
    fn running(&self) -> bool {
        !self.stop.load(Ordering::Acquire) && self.started.elapsed() < RESOLVER_LIMIT
    }

    fn response(&self, query: &[u8]) -> (RecordType, Vector<u8>) {
        assert!(query.len() >= 18);
        assert_eq!(
            usize::from(u16::from_be_bytes([query[0], query[1]])),
            query.len() - 2
        );
        assert_eq!(&query[2..14], &[0, 0, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0]);
        let kind = match &query[query.len() - 4..] {
            [0, 1, 0, 1] => RecordType::A,
            [0, 28, 0, 1] => RecordType::Aaaa,
            [0, 65, 0, 1] => RecordType::Https,
            _ => panic!("unexpected question"),
        };
        let expected = if kind == RecordType::Https {
            DnsQuestion::for_https_origin(&self.origin).unwrap()
        } else {
            DnsQuestion::new("localhost", kind).unwrap()
        };
        assert_eq!(&query[14..query.len() - 4], expected.name().wire());

        let mut service = Vector::new();
        // Priority 1, target localhost, ALPN h3 only, and a distinct service port.
        service
            .try_extend_from_slice(b"\0\x01\x09localhost\0\0\x01\0\x03\x02h3\0\x02\0\0\0\x03\0\x02")
            .unwrap();
        service
            .try_extend_from_slice(&self.service_port.to_be_bytes())
            .unwrap();
        let data = match kind {
            RecordType::A => &LOOPBACK[..],
            RecordType::Aaaa => &[][..],
            RecordType::Https => &service[..],
        };
        let mut reply = Vector::new();
        reply.try_extend_from_slice(query).unwrap();
        reply[4..6].copy_from_slice(&[0x81, 0x80]);
        if !data.is_empty() {
            reply[9] = 1;
            reply
                .try_extend_from_slice(&[
                    0xc0,
                    12,
                    0,
                    kind as u8,
                    0,
                    1,
                    0,
                    0,
                    0,
                    60,
                    0,
                    data.len() as u8,
                ])
                .unwrap();
            reply.try_extend_from_slice(data).unwrap();
        }
        let length = (reply.len() - 2) as u16;
        reply[..2].copy_from_slice(&length.to_be_bytes());
        (kind, reply)
    }

    fn serve_session(
        &self,
        listener: QuicServerListener,
        handle: QuicConnectionHandle,
        config: &TlsServerConfig,
        events: &Sender<SessionEvent>,
    ) -> Result<RecordType, QuicError> {
        let mut connection = listener.accept_with_protocol(config, QuicAlpn::Dns)?;
        events
            .try_send(SessionEvent::Established(handle))
            .map_err(|_| QuicError::Limit)?;
        let mut query = QuicStreamAssembler::new(512);
        while !query.is_finished() {
            for frame in connection.receive_frames()? {
                if let QuicFrame::Stream {
                    id,
                    offset,
                    fin,
                    data,
                } = frame
                {
                    assert_eq!(id, 0);
                    query.insert(offset, &data, fin)?;
                }
            }
        }
        let (kind, reply) = self.response(query.contiguous());
        // Complete both address exchanges before HTTPS can start the HTTP
        // race. This keeps its normal loser cancellation out of this test.
        if kind == RecordType::Https {
            while self.address_sessions_closed.load(Ordering::Acquire) < 2 {
                if !self.running() {
                    return Err(QuicError::SocketTimeout);
                }
                mrml_runtime::sleep_millis(1);
            }
        }
        connection.send_frames_flow_controlled(&[QuicFrame::Stream {
            id: 0,
            offset: 0,
            fin: true,
            data: reply,
        }])?;
        loop {
            if connection
                .receive_frames()?
                .iter()
                .any(|frame| matches!(frame, QuicFrame::ApplicationClose { code: 0, .. }))
            {
                if kind != RecordType::Https {
                    self.address_sessions_closed.fetch_add(1, Ordering::Release);
                }
                return Ok(kind);
            }
        }
    }
}

fn serve_doq(socket: UdpSocket, config: TlsServerConfig, resolver: Shared<LoopbackResolver>) {
    let mut endpoint = QuicServerEndpoint::from_socket(socket, SESSION_COUNT, 4).unwrap();
    let (events, completions) = blocking_channel(2 * SESSION_COUNT);
    let config = Shared::new(config);
    let mut jobs = Vector::new();
    let mut completed = Vector::new();
    while resolver.running() {
        while let Ok(event) = completions.try_recv() {
            match event {
                SessionEvent::Established(handle) => endpoint.mark_established(handle).unwrap(),
                SessionEvent::Finished(handle, kind) => {
                    completed.push(kind.unwrap());
                    match endpoint.remove_connection(handle) {
                        Ok(()) | Err(QuicError::ConnectionId) => {}
                        Err(error) => panic!("loopback resolver close: {error:?}"),
                    }
                }
            }
        }
        if completed.len() == SESSION_COUNT {
            break;
        }
        let datagram = match endpoint.receive() {
            Ok(datagram) => datagram,
            Err(QuicError::SocketRead) => continue,
            Err(error) => panic!("loopback resolver receive: {error:?}"),
        };
        assert_eq!(datagram.peer.ip, LOOPBACK);
        if let QuicEndpointRoute::NewInitial {
            original_destination_id,
            ..
        } = &datagram.route
        {
            assert!(jobs.len() < SESSION_COUNT);
            let original_destination_id = original_destination_id.clone();
            let handle = QuicConnectionHandle(jobs.len() as u64 + 1);
            let listener = endpoint
                .begin_routed_handshake(datagram, original_destination_id, handle, 16)
                .unwrap();
            let config = config.clone();
            let resolver = resolver.clone();
            let events = events.clone();
            jobs.push(
                spawn_joinable(move || {
                    let result = resolver.serve_session(listener, handle, &config, &events);
                    let _ = events.try_send(SessionEvent::Finished(handle, result));
                })
                .ok()
                .unwrap(),
            );
        } else {
            match endpoint.route_routed_datagram(datagram) {
                Ok(()) | Err(QuicError::ConnectionId) => {}
                Err(error) => panic!("loopback resolver route: {error:?}"),
            }
        }
    }
    endpoint.drain_connections();
    for job in jobs {
        assert!(job.join());
    }
    assert_eq!(completed.len(), SESSION_COUNT);
    for kind in [RecordType::A, RecordType::Aaaa, RecordType::Https] {
        assert!(completed.contains(&kind));
    }
}

struct ExactServiceRoute {
    origin_port: u16,
    service: SocketAddr,
    approved: usize,
    resolver: Shared<EncryptedResolver>,
}

impl DirectNetworkOwner for ExactServiceRoute {
    type Generation = u64;

    fn active_generation(&self) -> Option<Self::Generation> {
        // The two loopback endpoints are owned by this fixture for its lifetime.
        Some(1)
    }

    fn resolver_for_generation(
        &self,
        generation: Self::Generation,
    ) -> Option<Shared<EncryptedResolver>> {
        (generation == 1).then(|| self.resolver.clone())
    }
}

impl DirectRoutePolicy for ExactServiceRoute {
    fn network_is_current(&mut self) -> bool {
        true
    }

    fn permits_endpoint(
        &mut self,
        origin: &Url,
        endpoint: SocketAddr,
        transport: DirectTransport,
    ) -> bool {
        assert_eq!(origin.host, "localhost");
        assert_eq!(origin.port, self.origin_port);
        let allowed = endpoint == self.service && transport == DirectTransport::Quic;
        self.approved += usize::from(allowed);
        allowed
    }

    fn prefer_ipv6(&self) -> bool {
        false
    }

    fn selected_source(
        &self,
        endpoint: SocketAddr,
        transport: DirectTransport,
    ) -> Option<SelectedSource> {
        if endpoint != self.service || transport != DirectTransport::Quic {
            return None;
        }
        SelectedSource::new(self.service.ip(), 8, false)
            .map(|source| source.with_path_transport(PathTransport::Native))
    }

    fn ipv4_route_available(&self, address: core::net::Ipv4Addr) -> bool {
        address.is_loopback()
    }

    fn nat64_prefix(&self) -> Option<Nat64Prefix> {
        None
    }
}

#[test]
fn direct_happy_eyeballs_uses_doq_and_preserves_http3_origin() {
    let dns_config = super::fixture().expect("disposable localhost fixture");
    let h3_config = super::fixture()
        .expect("disposable localhost fixture")
        .with_protocols(&["h3"])
        .unwrap();
    // Keep the requested origin port reserved and distinct from both listeners.
    let origin_guard = UdpSocket::bind(LOOPBACK, 0).unwrap();
    let origin_port = origin_guard.local_port().unwrap();
    let service = QuicServerListener::bind(LOOPBACK, 0).unwrap();
    let service_port = service.local_port().unwrap();
    assert_ne!(origin_port, service_port);
    let resolver_socket = UdpSocket::bind(LOOPBACK, 0).unwrap();
    resolver_socket.set_read_timeout_millis(25).unwrap();
    resolver_socket.set_write_timeout_millis(250).unwrap();
    let resolver_port = resolver_socket.local_port().unwrap();

    let authority = mrml_runtime::mrml_format!("localhost:{origin_port}");
    let url = mrml_runtime::mrml_format!("https://{authority}/routed-doq");
    let resolver = Shared::new(LoopbackResolver {
        origin: Url::parse(&url).unwrap(),
        service_port,
        started: Instant::now(),
        address_sessions_closed: AtomicUsize::new(0),
        stop: AtomicBool::new(false),
    });
    let service_job = spawn_joinable(move || {
        let mut h3 = Http3ServerConnection::accept(service, &h3_config).unwrap();
        let (stream, request) = h3.next_request().unwrap();
        assert_eq!(request.method, "GET");
        assert_eq!(request.scheme, "https");
        assert_eq!(request.authority, authority);
        assert_eq!(request.target, "/routed-doq");
        h3.respond(stream, 200, &[], b"routed-doq").unwrap();
    })
    .ok()
    .unwrap();
    let resolver_job = {
        let resolver = resolver.clone();
        spawn_joinable(move || serve_doq(resolver_socket, dns_config, resolver))
            .ok()
            .unwrap()
    };

    let doq = DoqResolver::new("localhost", SocketAddr::from((LOOPBACK, resolver_port))).unwrap();
    let mut route = ExactServiceRoute {
        origin_port,
        service: SocketAddr::from((LOOPBACK, service_port)),
        approved: 0,
        resolver: Shared::new(EncryptedResolver::Quic(doq)),
    };
    let response = {
        let mut snapshot = DirectNetworkSnapshot::capture(&mut route).unwrap();
        Client::new().get_happy_eyeballs_on_snapshot(
            &url,
            &[],
            &mut snapshot,
            Duration::from_secs(6),
        )
    };
    if response.is_err() {
        resolver.stop.store(true, Ordering::Release);
    }
    let DirectResponse::Http3(response) = response.unwrap() else {
        panic!("expected HTTP/3");
    };
    assert_eq!(response.status, 200);
    assert_eq!(&response.body[..], b"routed-doq");
    assert!(route.approved > 0);
    assert!(resolver_job.join());
    assert!(service_job.join());
    drop(origin_guard);
}
