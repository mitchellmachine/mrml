extern crate std;

use core::net::SocketAddr;
use core::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use core::time::Duration;

use mrml_runtime::{
    Instant, IoBudget, NetError, Sender, Shared, TcpStream, UdpSocket, Vector, blocking_channel,
    spawn_joinable,
};
use mrml_tls::{QuicAlpn, TlsServerConfig};

use crate::dns::{DnsQuestion, DoqClientProgress, DoqResolver, EncryptedResolver, RecordType};
use crate::happy_eyeballs::{
    DirectNetworkOwner, DirectNetworkSnapshot, DirectResponse, DirectRoutePolicy,
    DirectSocketProvider, DirectSocketPurpose, DirectTransport, HappyEyeballsError, Nat64Prefix,
    PathTransport, SelectedSource,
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

#[derive(Default)]
struct RoutedDoqProgress {
    dns_initials: AtomicUsize,
    dns_sessions: AtomicUsize,
    dns_replies: [AtomicUsize; SESSION_COUNT],
    resolver_finished: AtomicBool,
    h3: AtomicUsize,
}

impl RoutedDoqProgress {
    fn dns(&self, kind: RecordType) -> &AtomicUsize {
        &self.dns_replies[match kind {
            RecordType::A => 0,
            RecordType::Aaaa => 1,
            RecordType::Https => 2,
        }]
    }

    fn dns_stage(&self, kind: RecordType) -> &'static str {
        ["query not received", "query checked", "reply sent", "reply acknowledged"]
            [self.dns(kind).load(Ordering::Acquire)]
    }

    fn h3_stage(&self) -> &'static str {
        [
            "accept not entered",
            "accept entered",
            "connection accepted",
            "request checked",
            "response sent",
        ]
            [self.h3.load(Ordering::Acquire)]
    }

    fn failure_message(
        &self,
        error: &HappyEyeballsError,
        approvals: usize,
        aaaa: &DoqClientProgress,
    ) -> mrml_runtime::Text {
        let aaaa_client = aaaa.label();
        mrml_runtime::mrml_format!(
            "routed DoQ fixture: {error:?}; resolver ready; AAAA client: {aaaa_client}; \
             registered DNS Initials: {}; authenticated DNS sessions {}/{}; \
             A: {}; AAAA: {}; HTTPS: {}; H3: {}; route approvals: {approvals}; resolver finished: {}",
            self.dns_initials.load(Ordering::Acquire),
            self.dns_sessions.load(Ordering::Acquire),
            SESSION_COUNT,
            self.dns_stage(RecordType::A),
            self.dns_stage(RecordType::Aaaa),
            self.dns_stage(RecordType::Https),
            self.h3_stage(),
            self.resolver_finished.load(Ordering::Acquire),
        )
    }
}

#[test]
fn routed_doq_failure_report_distinguishes_milestones_before_cleanup() {
    let progress = RoutedDoqProgress::default();
    let error = HappyEyeballsError::Deadline;
    let aaaa = DoqClientProgress::default();
    let ready = progress.failure_message(&error, 0, &aaaa);
    assert_eq!(
        ready.as_str(),
        concat!(
            "routed DoQ fixture: Deadline; resolver ready; AAAA client: not entered; ",
            "registered DNS Initials: 0; authenticated DNS sessions 0/3; ",
            "A: query not received; AAAA: query not received; HTTPS: query not received; ",
            "H3: accept not entered; route approvals: 0; resolver finished: false",
        )
    );

    // The server knows two sessions here. It cannot associate an Initial
    // with a particular question until it receives the DNS stream.
    aaaa.connecting();
    progress.dns_initials.store(2, Ordering::Release);
    progress.dns_sessions.store(2, Ordering::Release);
    progress.dns(RecordType::A).store(3, Ordering::Release);
    progress.dns(RecordType::Https).store(1, Ordering::Release);
    let connecting = progress.failure_message(&error, 0, &aaaa);
    assert!(connecting.as_str().contains(
        "AAAA client: connecting; registered DNS Initials: 2; authenticated DNS sessions 2/3; "
    ));
    assert!(connecting.as_str().contains("AAAA: query not received;"));
    aaaa.connect_result(false);
    let failed = progress.failure_message(&error, 0, &aaaa);
    assert!(failed.as_str().contains("AAAA client: connect failed;"));
    assert!(failed.as_str().contains("AAAA: query not received;"));

    let aaaa = DoqClientProgress::default();
    aaaa.connecting();
    aaaa.connect_result(true);
    progress.dns_initials.store(3, Ordering::Release);
    progress.dns_sessions.store(3, Ordering::Release);
    progress.dns(RecordType::A).store(3, Ordering::Release);
    progress.dns(RecordType::Aaaa).store(2, Ordering::Release);
    progress.dns(RecordType::Https).store(1, Ordering::Release);
    progress.h3.store(1, Ordering::Release);
    let dns = progress.failure_message(&error, 0, &aaaa);
    assert_eq!(
        dns.as_str(),
        concat!(
            "routed DoQ fixture: Deadline; resolver ready; AAAA client: connected; ",
            "registered DNS Initials: 3; authenticated DNS sessions 3/3; ",
            "A: reply acknowledged; AAAA: reply sent; HTTPS: query checked; ",
            "H3: accept entered; route approvals: 0; resolver finished: false",
        )
    );

    progress.dns(RecordType::Aaaa).store(3, Ordering::Release);
    progress.dns(RecordType::Https).store(3, Ordering::Release);
    progress.h3.store(4, Ordering::Release);
    let response = progress.failure_message(&error, 2, &aaaa);
    assert_eq!(
        response.as_str(),
        concat!(
            "routed DoQ fixture: Deadline; resolver ready; AAAA client: connected; ",
            "registered DNS Initials: 3; authenticated DNS sessions 3/3; ",
            "A: reply acknowledged; AAAA: reply acknowledged; HTTPS: reply acknowledged; ",
            "H3: response sent; route approvals: 2; resolver finished: false",
        )
    );
    for report in [ready, connecting, failed, dns, response] {
        assert!(report.len() <= 320);
        assert!(!report.as_str().contains('\n'));
    }
    assert!(!progress.resolver_finished.load(Ordering::Acquire));
}

struct LoopbackResolver {
    origin: Url,
    service_port: u16,
    started: Instant,
    address_replies_acknowledged: AtomicUsize,
    stop: AtomicBool,
    progress: RoutedDoqProgress,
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
        let progress = self.progress.dns(kind);
        progress.store(1, Ordering::Release);
        // Let both address replies arrive before the HTTPS reply can start
        // the race. A best-effort application close is not a delivery barrier.
        if kind == RecordType::Https {
            while self.address_replies_acknowledged.load(Ordering::Acquire) < 2 {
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
        progress.store(2, Ordering::Release);
        while connection.has_unacknowledged_packets_for_test() {
            if connection.receive_frames()?.iter().any(|frame| {
                matches!(frame, QuicFrame::ApplicationClose { code, .. } if *code != 0)
            }) {
                return Err(QuicError::ProtocolViolation);
            }
        }
        progress.store(3, Ordering::Release);
        if kind != RecordType::Https {
            self.address_replies_acknowledged.fetch_add(1, Ordering::Release);
        }
        Ok(kind)
    }
}

fn serve_doq(
    socket: UdpSocket,
    config: TlsServerConfig,
    resolver: Shared<LoopbackResolver>,
    ready: Sender<()>,
) {
    let mut endpoint = QuicServerEndpoint::from_socket(socket, SESSION_COUNT, 4).unwrap();
    let (events, completions) = blocking_channel(2 * SESSION_COUNT);
    let config = Shared::new(config);
    let mut jobs = Vector::new();
    let mut completed = Vector::new();
    ready.send(()).unwrap();
    while resolver.running() {
        while let Ok(event) = completions.try_recv() {
            match event {
                SessionEvent::Established(handle) => {
                    endpoint.mark_established(handle).unwrap();
                    resolver.progress.dns_sessions.fetch_add(1, Ordering::Release);
                }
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
            resolver.progress.dns_initials.fetch_add(1, Ordering::Release);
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
    resolver.progress.resolver_finished.store(true, Ordering::Release);
}

struct FixtureSockets {
    resolver: SocketAddr,
    destination: SocketAddr,
    live: AtomicBool,
    retire_after_udp_bind: bool,
    resolver_opens: AtomicUsize,
    destination_opens: AtomicUsize,
}

impl FixtureSockets {
    fn new(resolver: SocketAddr, destination: SocketAddr) -> Self {
        Self {
            resolver,
            destination,
            live: AtomicBool::new(true),
            retire_after_udp_bind: false,
            resolver_opens: AtomicUsize::new(0),
            destination_opens: AtomicUsize::new(0),
        }
    }

    fn admit(
        &self,
        purpose: DirectSocketPurpose,
        endpoint: SocketAddr,
    ) -> Result<&AtomicUsize, NetError> {
        let (expected, opens) = match purpose {
            DirectSocketPurpose::Resolver => (self.resolver, &self.resolver_opens),
            DirectSocketPurpose::Destination => (self.destination, &self.destination_opens),
        };
        if !self.is_current() || !endpoint.ip().is_loopback() || endpoint != expected {
            return Err(NetError::InvalidAddress);
        }
        Ok(opens)
    }

    fn assert_service_exchange(&self) {
        assert_eq!(self.resolver_opens.load(Ordering::Acquire), 3);
        assert_eq!(self.destination_opens.load(Ordering::Acquire), 1);
    }
}

impl DirectSocketProvider for FixtureSockets {
    fn is_current(&self) -> bool {
        self.live.load(Ordering::Acquire)
    }

    fn connect_tcp(
        &self,
        purpose: DirectSocketPurpose,
        endpoint: SocketAddr,
        budget: IoBudget,
    ) -> Result<TcpStream, NetError> {
        let opens = self.admit(purpose, endpoint)?;
        let stream = TcpStream::connect_address_bounded(endpoint, budget)?;
        assert!(stream.observe_endpoints().unwrap().concrete_local().unwrap().ip().is_loopback());
        opens.fetch_add(1, Ordering::Release);
        Ok(stream)
    }

    fn bind_udp(
        &self,
        purpose: DirectSocketPurpose,
        mut endpoint: SocketAddr,
        budget: &IoBudget,
    ) -> Result<UdpSocket, NetError> {
        let opens = self.admit(purpose, endpoint)?;
        budget.remaining_millis().ok_or(NetError::TimeoutFailed)?;
        endpoint.set_port(0);
        let socket = UdpSocket::bind_address(endpoint)?;
        assert_eq!(socket.observe_endpoints().unwrap().local().ip(), endpoint.ip());
        opens.fetch_add(1, Ordering::Release);
        if self.retire_after_udp_bind {
            self.live.store(false, Ordering::Release);
        }
        Ok(socket)
    }
}

struct ExactServiceRoute {
    origin_port: u16,
    service: SocketAddr,
    transport: DirectTransport,
    approved: usize,
    resolver: Shared<EncryptedResolver>,
    sockets: Option<Shared<FixtureSockets>>,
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

    fn sockets_for_generation(&self, generation: u64) -> Option<Shared<dyn DirectSocketProvider>> {
        if generation != 1 {
            return None;
        }
        let sockets: Shared<dyn DirectSocketProvider> = self.sockets.as_ref()?.clone();
        Some(sockets)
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
        let allowed = endpoint == self.service && transport == self.transport;
        self.approved += usize::from(allowed);
        allowed
    }

    fn prefer_ipv6(&self) -> bool {
        self.service.is_ipv6()
    }

    fn selected_source(
        &self,
        endpoint: SocketAddr,
        transport: DirectTransport,
    ) -> Option<SelectedSource> {
        if self.sockets.is_some() || endpoint != self.service || transport != DirectTransport::Quic {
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
    exercise_routed_doq(false);
}

#[test]
fn owner_sockets_route_ipv4_doq_and_http3() {
    exercise_routed_doq(true);
}

#[test]
fn owned_doq_retirement_leaves_an_independent_loopback_peer_available() {
    // Reserve both peers before the first operation. The second resolver's
    // workers and clocks start only when its own operation begins.
    let first = RoutedDoqListeners::bind();
    let second = RoutedDoqListeners::bind();
    assert_ne!(
        first.resolver_socket.local_port().unwrap(),
        second.resolver_socket.local_port().unwrap()
    );
    assert_ne!(
        first.service.local_port().unwrap(),
        second.service.local_port().unwrap()
    );

    exercise_routed_doq_with(true, first, b"first owned response", Some("first"));
    exercise_routed_doq_with(true, second, b"second owned response", Some("second"));
}

struct RoutedDoqListeners {
    origin_guard: UdpSocket,
    service: QuicServerListener,
    resolver_socket: UdpSocket,
}

impl RoutedDoqListeners {
    fn bind() -> Self {
        // Keep the requested origin port reserved and distinct from the listeners.
        Self {
            origin_guard: UdpSocket::bind(LOOPBACK, 0).unwrap(),
            service: QuicServerListener::bind(LOOPBACK, 0).unwrap(),
            resolver_socket: UdpSocket::bind(LOOPBACK, 0).unwrap(),
        }
    }
}

fn exercise_routed_doq(owned: bool) {
    exercise_routed_doq_with(owned, RoutedDoqListeners::bind(), b"routed-doq", None);
}

fn exercise_routed_doq_with(
    owned: bool,
    listeners: RoutedDoqListeners,
    body: &'static [u8],
    exchange_label: Option<&'static str>,
) {
    if let Some(label) = exchange_label {
        std::eprintln!("owned DoQ exchange={label}; starting");
    }
    let dns_config = super::fixture().expect("disposable localhost fixture");
    let h3_config = super::fixture()
        .expect("disposable localhost fixture")
        .with_protocols(&["h3"])
        .unwrap();
    let RoutedDoqListeners { origin_guard, service, resolver_socket } = listeners;
    let origin_port = origin_guard.local_port().unwrap();
    let service_port = service.local_port().unwrap();
    assert_ne!(origin_port, service_port);
    resolver_socket.set_read_timeout_millis(25).unwrap();
    resolver_socket.set_write_timeout_millis(250).unwrap();
    let resolver_port = resolver_socket.local_port().unwrap();

    let authority = mrml_runtime::mrml_format!("localhost:{origin_port}");
    let url = mrml_runtime::mrml_format!("https://{authority}/routed-doq");
    let resolver = Shared::new(LoopbackResolver {
        origin: Url::parse(&url).unwrap(),
        service_port,
        started: Instant::now(),
        address_replies_acknowledged: AtomicUsize::new(0),
        stop: AtomicBool::new(false),
        progress: RoutedDoqProgress::default(),
    });
    let service_resolver = resolver.clone();
    let service_job = spawn_joinable(move || {
        let progress = &service_resolver.progress.h3;
        progress.store(1, Ordering::Release);
        let mut h3 = Http3ServerConnection::accept(service, &h3_config)
            .expect("routed DoQ fixture H3 accept");
        progress.store(2, Ordering::Release);
        let (stream, request) = h3.next_request().expect("routed DoQ fixture H3 request");
        assert_eq!(request.method, "GET");
        assert_eq!(request.scheme, "https");
        assert_eq!(request.authority, authority);
        assert_eq!(request.target, "/routed-doq");
        progress.store(3, Ordering::Release);
        h3.respond(stream, 200, &[], body)
            .expect("routed DoQ fixture H3 response");
        progress.store(4, Ordering::Release);
    })
    .ok()
    .unwrap();
    let (ready, resolver_ready) = blocking_channel(1);
    let resolver_job = {
        let resolver = resolver.clone();
        spawn_joinable(move || serve_doq(resolver_socket, dns_config, resolver, ready))
            .ok()
            .unwrap()
    };

    resolver_ready.recv().expect("routed DoQ fixture resolver readiness");

    let resolver_endpoint = SocketAddr::from((LOOPBACK, resolver_port));
    let service_endpoint = SocketAddr::from((LOOPBACK, service_port));
    let aaaa = Shared::new(DoqClientProgress::default());
    let doq = DoqResolver::new("localhost", resolver_endpoint)
        .unwrap()
        .with_aaaa_progress(aaaa.clone());
    let a = exchange_label.map(|_| Shared::new(DoqClientProgress::default()));
    let https = exchange_label.map(|_| Shared::new(DoqClientProgress::default()));
    let doq = match (&a, &https) {
        (Some(a), Some(https)) => doq
            .with_a_progress(a.clone())
            .with_https_progress(https.clone()),
        _ => doq,
    };
    let mut route = ExactServiceRoute {
        origin_port,
        service: service_endpoint,
        transport: DirectTransport::Quic,
        approved: 0,
        resolver: Shared::new(EncryptedResolver::Quic(doq)),
        sockets: owned.then(|| Shared::new(FixtureSockets::new(resolver_endpoint, service_endpoint))),
    };
    let response = {
        let mut snapshot = DirectNetworkSnapshot::capture(&mut route).unwrap();
        if owned {
            Client::new().get_happy_eyeballs_on_owned_sockets(
                &url, &[], &mut snapshot, Duration::from_secs(6),
            )
        } else {
            Client::new().get_happy_eyeballs_on_snapshot(
                &url, &[], &mut snapshot, Duration::from_secs(6),
            )
        }
    };
    if let Err(error) = &response {
        resolver.stop.store(true, Ordering::Release);
        let failure = resolver.progress.failure_message(error, route.approved, &aaaa);
        if let (Some(label), Some(a), Some(https)) = (exchange_label, &a, &https) {
            panic!(
                "owned DoQ exchange={label}; A client: {}; HTTPS client: {}; {failure}",
                a.label(),
                https.label(),
            );
        }
        panic!("{failure}");
    }
    let DirectResponse::Http3(response) = response.unwrap() else {
        panic!("expected HTTP/3");
    };
    assert_eq!(response.status, 200);
    assert_eq!(&response.body[..], body);
    assert!(route.approved > 0);
    if let Some(sockets) = &route.sockets {
        sockets.assert_service_exchange();
    }
    assert!(resolver_job.join());
    assert!(service_job.join());
    assert_eq!(aaaa.label(), "connected");
    assert_eq!(resolver.progress.dns_initials.load(Ordering::Acquire), SESSION_COUNT);
    assert!(resolver.progress.resolver_finished.load(Ordering::Acquire));
    assert_eq!(resolver.progress.h3_stage(), "response sent");
    if let (Some(label), Some(a), Some(https)) = (exchange_label, &a, &https) {
        std::eprintln!(
            "owned DoQ exchange={label}; A client: {}; HTTPS client: {}; complete",
            a.label(),
            https.label(),
        );
        assert_eq!(a.label(), "query sent");
    }
    drop(origin_guard);
}

#[test]
fn owner_sockets_route_ipv6_doh_and_https() {
    use mrml_runtime::TcpListener;
    use mrml_tls::TlsServerStream;

    let service = TcpListener::bind_address(super::loopback(0)).unwrap();
    let origin_port = service.local_port().unwrap();
    let service_endpoint = super::loopback(origin_port);
    let dns = TcpListener::bind_address(super::loopback(0)).unwrap();
    let resolver_endpoint = super::loopback(dns.local_port().unwrap());
    let (resolver, dns_job) = super::race_resolver_on_listener(
        dns,
        super::fixture().expect("disposable localhost fixture"),
        b"http/1.1",
        super::RaceDnsFixture::Ordinary,
    );
    let config = super::fixture().expect("disposable localhost fixture")
        .with_protocols(&["http/1.1"]).unwrap();
    let service_job = spawn_joinable(move || {
        let stream = service.accept().unwrap();
        assert_eq!(stream.peer_ip_address().unwrap().ip(), service_endpoint.ip());
        let mut tls = TlsServerStream::accept(stream, &config).unwrap();
        let mut request = [0; 1024];
        let n = tls.read(&mut request).unwrap();
        assert!(request[..n].starts_with(b"GET /owned-tcp HTTP/1.1\r\nHost: localhost:"));
        tls.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
            .unwrap();
    }).ok().unwrap();
    let mut route = ExactServiceRoute {
        origin_port,
        service: service_endpoint,
        transport: DirectTransport::Tcp,
        approved: 0,
        resolver,
        sockets: Some(Shared::new(FixtureSockets::new(resolver_endpoint, service_endpoint))),
    };
    let url = mrml_runtime::mrml_format!("https://localhost:{origin_port}/owned-tcp");
    let mut snapshot = DirectNetworkSnapshot::capture(&mut route).unwrap();
    let response = Client::new().get_happy_eyeballs_on_owned_sockets(
        &url, &[], &mut snapshot, Duration::from_secs(6),
    ).unwrap();
    let DirectResponse::Http1(mut response) = response else { panic!("expected HTTP/1.1") };
    assert_eq!(&response.read_to_end(2).unwrap()[..], b"ok");
    route.sockets.as_ref().unwrap().assert_service_exchange();
    assert!(dns_job.join());
    assert!(service_job.join());
}

#[test]
fn retired_owner_socket_provider_refuses_without_runtime_fallback() {
    let resolver_socket = UdpSocket::bind(LOOPBACK, 0).unwrap();
    let resolver_endpoint = resolver_socket.observe_endpoints().unwrap().local();
    let service = SocketAddr::from((LOOPBACK, 8443));
    let mut sockets = FixtureSockets::new(resolver_endpoint, service);
    sockets.retire_after_udp_bind = true;
    let sockets = Shared::new(sockets);
    let mut route = ExactServiceRoute {
        origin_port: service.port(),
        service,
        transport: DirectTransport::Quic,
        approved: 0,
        resolver: Shared::new(EncryptedResolver::Quic(
            DoqResolver::new("localhost", resolver_endpoint).unwrap(),
        )),
        sockets: Some(sockets.clone()),
    };
    {
        let mut snapshot = DirectNetworkSnapshot::capture(&mut route).unwrap();
        assert!(matches!(
            Client::new().get_happy_eyeballs_on_owned_sockets(
                "https://localhost:8443/",
                &[],
                &mut snapshot,
                Duration::from_secs(2),
            ),
            Err(HappyEyeballsError::NetworkChanged)
        ));
    }
    assert!(sockets.resolver_opens.load(Ordering::Acquire) > 0);
    assert_eq!(sockets.destination_opens.load(Ordering::Acquire), 0);
    assert_eq!(route.approved, 0);

    route.sockets = None;
    let mut snapshot = DirectNetworkSnapshot::capture(&mut route).unwrap();
    assert!(matches!(
        Client::new().get_happy_eyeballs_on_owned_sockets(
            "https://localhost:8443/",
            &[],
            &mut snapshot,
            Duration::from_secs(2),
        ),
        Err(HappyEyeballsError::NoConnection)
    ));
    let idle = IoBudget::new(Duration::from_millis(100));
    assert!(matches!(
        resolver_socket.receive_address_bounded(&mut [0; 1], &idle),
        Err(NetError::TimeoutFailed)
    ));
}

#[test]
fn owned_tcp_stream_requires_the_original_operation_budget_before_tls() {
    let listener = mrml_runtime::TcpListener::bind_address(super::loopback(0)).unwrap();
    let peer = super::loopback(listener.local_port().unwrap());
    let operation = IoBudget::new(Duration::from_secs(2));
    let unrelated = IoBudget::new(Duration::from_secs(2));
    let stream = TcpStream::connect_address_bounded(peer, unrelated).unwrap();
    let mut server = listener.accept().unwrap();
    server.set_read_timeout_millis(250).unwrap();
    let result = mrml_tls::TlsClientStream::authenticate_bounded_stream(
        "localhost",
        peer,
        &["http/1.1"],
        stream,
        &operation,
        || panic!("stream with unrelated budget reached TLS"),
    );
    assert!(matches!(result, Err(mrml_tls::TlsError::Io)));
    assert_eq!(server.read(&mut [0; 1]), Ok(0));
}
