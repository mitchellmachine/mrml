use super::*;
use core::net::{Ipv6Addr, SocketAddr, SocketAddrV6};
use mrml_runtime::{TcpListener, read_file, spawn_joinable};
use mrml_tls::{TlsServerConfig, TlsServerStream};

#[path = "direct_doq_tests.rs"]
mod direct_doq;

fn loopback(port: u16) -> SocketAddr {
    SocketAddr::V6(SocketAddrV6::new(Ipv6Addr::LOCALHOST, port, 0, 0))
}

fn fixture() -> Option<TlsServerConfig> {
    let dir = mrml_runtime::environment_variable("MRML_HTTP_IPV6_FIXTURE")?;
    let load =
        |name| read_file(&mrml_runtime::join_path(&dir, name)).expect("missing IPv6 TLS fixture");
    let leaf = load("leaf.der");
    let ca = load("ca.der");
    let now = mrml_runtime::unix_time_seconds().unwrap();
    assert_eq!(
        mrml_tls::verify_server_chain("localhost", &[&leaf, &ca]),
        Ok(()),
        "TLS certificate fixture"
    );
    assert_eq!(
        mrml_tls::verify_stapled_ocsp(
            &load("staple.der"),
            &mrml_tls::Certificate::parse(&leaf).unwrap(),
            &mrml_tls::Certificate::parse(&ca).unwrap(),
            now
        ),
        Ok(()),
        "OCSP fixture"
    );
    let mut chain = load("leaf.pem");
    chain.try_extend_from_slice(&load("ca.pem")).unwrap();
    Some(
        TlsServerConfig::from_pem(&chain, &load("leaf-key.pem"))
            .unwrap()
            .with_ocsp_response(&load("staple.der"))
            .unwrap(),
    )
}

#[test]
fn explicit_endpoint_rejects_a_port_outside_the_url() {
    assert!(matches!(
        Client::new().get_endpoint("https://localhost:444/", loopback(443), &[]),
        Err(HttpError::InvalidUrl)
    ));
}

#[test]
fn authenticated_https_one_over_ipv6_when_configured() {
    let Some(config) = fixture() else { return };
    let listener = TcpListener::bind_address(loopback(0)).unwrap();
    let port = listener.local_port().unwrap();
    let Ok(worker) = spawn_joinable(move || {
        let mut connection = TlsServerStream::accept(listener.accept().unwrap(), &config).unwrap();
        let mut request = [0; 1024];
        let n = connection.read(&mut request).unwrap();
        assert!(request[..n].starts_with(b"GET /ipv6 HTTP/1.1\r\nHost: localhost:"));
        connection
            .write_all(b"HTTP/1.1 103 Early Hints\r\nLink: </style.css>; rel=preload\r\n\r\nHTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
            .unwrap();
    }) else {
        panic!("IPv6 HTTP/1.1 test listener failed")
    };
    let url = mrml_runtime::mrml_format!("https://localhost:{port}/ipv6");
    let mut response = Client::new()
        .get_endpoint(&url, loopback(port), &[])
        .unwrap();
    assert_eq!(response.status, 200);
    assert!(response.header("link").is_none());
    let mut body = [0; 2];
    assert_eq!(response.read(&mut body), Ok(2));
    assert_eq!(&body, b"ok");
    assert!(worker.join());
}

#[test]
fn authenticated_http_two_over_ipv6_when_configured() {
    let Some(config) = fixture() else { return };
    let config = config.with_protocols(&["h2"]).unwrap();
    let listener = TcpListener::bind_address(loopback(0)).unwrap();
    let port = listener.local_port().unwrap();
    let (done, finished) = mrml_runtime::blocking_channel(1);
    let Ok(worker) = spawn_joinable(move || {
        let tls = TlsServerStream::accept(listener.accept().unwrap(), &config).unwrap();
        let mut connection = Http2ServerConnection::accept(tls).unwrap();
        let (id, request) = connection.next_request().unwrap();
        assert_eq!(request.target, "/ipv6");
        connection.respond(id, 200, &[], b"ok").unwrap();
        let _ = finished.recv();
    }) else {
        panic!("IPv6 HTTP/2 test listener failed")
    };
    let mut client = Http2ClientConnection::connect_endpoint("localhost", loopback(port)).unwrap();
    let response = client.request("GET", "localhost", "/ipv6", &[]).unwrap();
    assert_eq!(response.status, 200);
    assert_eq!(&response.body[..], b"ok");
    done.send(()).unwrap();
    assert!(worker.join());
}

#[test]
fn authenticated_http_three_over_ipv6_when_configured() {
    for version in [QuicVersion::V1, QuicVersion::V2] {
        let Some(config) = fixture() else { return };
        let config = config.with_protocols(&["h3"]).unwrap();
        let listener = QuicServerListener::bind_address(loopback(0)).unwrap();
        let port = listener.local_port().unwrap();
        let Ok(worker) = spawn_joinable(move || {
            let mut connection = Http3ServerConnection::accept(listener, &config).unwrap();
            let (id, request) = connection.next_request().unwrap();
            assert_eq!(request.target, "/ipv6");
            connection.respond(id, 200, &[], b"ok").unwrap();
        }) else {
            panic!("IPv6 HTTP/3 test listener failed")
        };
        let mut client =
            Http3ClientConnection::connect_endpoint("localhost", loopback(port), version).unwrap();
        let response = client.request("GET", "localhost", "/ipv6", &[]).unwrap();
        assert_eq!(response.status, 200);
        assert_eq!(&response.body[..], b"ok");
        assert!(worker.join());
    }
}

#[test]
fn authenticated_doh_over_ipv6_when_configured() {
    use crate::dns::{DnsQuestion, DnsRecord, DohResolver, RecordType};
    use core::net::Ipv4Addr;

    let Some(config) = fixture() else { return };
    let listener = TcpListener::bind_address(loopback(0)).unwrap();
    let port = listener.local_port().unwrap();
    let Ok(worker) = spawn_joinable(move || {
        for (kind, record) in [
            (1u8, &b"\xc0\0\x02\x01"[..]),
            (28, &Ipv6Addr::LOCALHOST.octets()[..]),
            (65, &b"\0\x01\0\0\x01\0\x03\x02h3"[..]),
        ] {
            let mut tls = TlsServerStream::accept(listener.accept().unwrap(), &config).unwrap();
            let mut request = [0; 1024];
            let mut used = 0;
            let header_end = loop {
                let count = tls.read(&mut request[used..]).unwrap();
                assert!(count > 0, "missing DNS HTTP request head");
                used += count;
                if let Some(pos) = request[..used].windows(4).position(|w| w == b"\r\n\r\n") {
                    break pos + 4;
                }
            };
            let head = core::str::from_utf8(&request[..header_end]).unwrap();
            assert!(head.starts_with("POST /dns-query HTTP/1.1\r\nHost: localhost:"));
            assert!(head.contains("\r\nContent-Type: application/dns-message\r\n"));
            assert!(head.contains("\r\nAccept: application/dns-message\r\n"));
            let expected = b"\0\0\x01\0\0\x01\0\0\0\0\0\0\x06origin\x07example\0\0";
            let body_end = header_end + expected.len() + 3;
            while used < body_end {
                let count = tls.read(&mut request[used..body_end]).unwrap();
                assert!(count > 0, "missing DNS HTTP request body");
                used += count;
            }
            assert_eq!(&request[header_end..body_end - 3], expected);
            assert_eq!(&request[body_end - 3..body_end], &[kind, 0, 1]);

            let mut reply = Vector::new();
            reply
                .try_extend_from_slice(&request[header_end..body_end])
                .unwrap();
            reply[2..4].copy_from_slice(&[0x81, 0x80]);
            reply[7] = 1;
            reply
                .try_extend_from_slice(&[
                    0xc0,
                    0x0c,
                    0,
                    kind,
                    0,
                    1,
                    0,
                    0,
                    0,
                    60,
                    0,
                    record.len() as u8,
                ])
                .unwrap();
            reply.try_extend_from_slice(record).unwrap();
            let head = mrml_runtime::mrml_format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/dns-message\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                reply.len()
            );
            tls.write_all(head.as_bytes()).unwrap();
            tls.write_all(&reply).unwrap();
        }
        let mut tls = TlsServerStream::accept(listener.accept().unwrap(), &config).unwrap();
        // Drain the request before returning a redirect. No second listener
        // is started: the client must return the HTTP error without following it.
        let mut request = [0; 1024];
        assert!(tls.read(&mut request).unwrap() > 0);
        assert!(tls.read(&mut request).unwrap() > 0);
        tls.write_all(
            b"HTTP/1.1 302 Found\r\nLocation: https://localhost:1/dns-query\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
        )
        .unwrap();
    }) else {
        panic!("IPv6 DoH test listener failed")
    };

    let resolver_url = mrml_runtime::mrml_format!("https://localhost:{port}/dns-query");
    let resolver = DohResolver::new(&resolver_url, loopback(port)).unwrap();
    let query = |kind| resolver.query(&DnsQuestion::new("origin.example", kind).unwrap());
    let v4 = query(RecordType::A).unwrap();
    assert_eq!(
        v4.records().next(),
        Some(DnsRecord::A(Ipv4Addr::new(192, 0, 2, 1)))
    );
    let v6 = query(RecordType::Aaaa).unwrap();
    assert_eq!(
        v6.records().next(),
        Some(DnsRecord::Aaaa(Ipv6Addr::LOCALHOST))
    );
    let service = query(RecordType::Https).unwrap();
    let Some(DnsRecord::Https(binding)) = service.records().next() else {
        panic!("expected HTTPS binding")
    };
    assert_eq!(binding.alpn().next(), Some(&b"h3"[..]));
    assert!(matches!(
        query(RecordType::A),
        Err(crate::dns::DnsError::HttpResponse)
    ));
    assert!(worker.join());
}

fn quic_dns_fixture_query(address: SocketAddr, version: QuicVersion, kind: crate::dns::RecordType) {
    use crate::dns::{DnsQuestion, DnsRecord, DoqResolver, RecordType};

    let Some(config) = fixture() else { return };
    let listener = QuicServerListener::bind_address(address)
        .unwrap()
        .test_confirmation_only();
    let endpoint = SocketAddr::new(address.ip(), listener.local_port().unwrap());
    let Ok(worker) = spawn_joinable(move || {
        let mut connection = listener
            .accept_with_protocol(&config, mrml_tls::QuicAlpn::Dns)
            .unwrap();
        assert_eq!(connection.version(), version);
        let mut query = QuicStreamAssembler::new(512);
        while !query.is_finished() {
            for frame in connection.receive_frames().unwrap() {
                if let QuicFrame::Stream {
                    id,
                    offset,
                    fin,
                    data,
                } = frame
                {
                    assert_eq!(id, 0);
                    query.insert(offset, &data, fin).unwrap();
                }
            }
        }
        let query = query.contiguous();
        assert_eq!(
            u16::from_be_bytes([query[0], query[1]]) as usize,
            query.len() - 2
        );
        assert_eq!(
            &query[2..query.len() - 3],
            b"\0\0\x01\0\0\x01\0\0\0\0\0\0\x06origin\x07example\0\0"
        );
        assert_eq!(&query[query.len() - 3..], &[kind as u8, 0, 1]);

        let v6 = Ipv6Addr::LOCALHOST.octets();
        let answer = match kind {
            RecordType::A => &b"\xc0\0\x02\x01"[..],
            RecordType::Aaaa => &v6,
            RecordType::Https => b"\0\x01\0\0\x01\0\x03\x02h3",
        };
        let mut reply = Vector::new();
        reply.try_extend_from_slice(query).unwrap();
        reply[4..6].copy_from_slice(&[0x81, 0x80]);
        reply[9] = 1;
        reply
            .try_extend_from_slice(&[
                0xc0,
                0x0c,
                0,
                kind as u8,
                0,
                1,
                0,
                0,
                0,
                60,
                0,
                answer.len() as u8,
            ])
            .unwrap();
        reply.try_extend_from_slice(answer).unwrap();
        let size = (reply.len() - 2) as u16;
        reply[..2].copy_from_slice(&size.to_be_bytes());

        // Split the length prefix and finish separately from the payload.
        for (offset, data, fin) in [
            (0, &reply[..1], false),
            (1, &reply[1..], false),
            (reply.len(), &[][..], true),
        ] {
            let mut bytes = Vector::new();
            bytes.try_extend_from_slice(data).unwrap();
            connection
                .send_frames(&[QuicFrame::Stream {
                    id: 0,
                    offset: offset as u64,
                    fin,
                    data: bytes,
                }])
                .unwrap();
        }
        loop {
            let frames = connection.receive_frames().unwrap();
            if frames
                .iter()
                .any(|frame| matches!(frame, QuicFrame::ApplicationClose { code: 0, .. }))
            {
                break;
            }
        }
    }) else {
        panic!("DNS-over-QUIC test listener failed")
    };

    let reply = DoqResolver::new("localhost", endpoint)
        .unwrap()
        .with_version(version)
        .query(&DnsQuestion::new("origin.example", kind).unwrap())
        .unwrap();
    let mut records = reply.records();
    match records.next().unwrap() {
        DnsRecord::A(ip) => assert_eq!(ip.octets(), [192, 0, 2, 1]),
        DnsRecord::Aaaa(ip) => assert_eq!(ip, Ipv6Addr::LOCALHOST),
        DnsRecord::Https(value) => assert_eq!(value.alpn().next(), Some(&b"h3"[..])),
    }
    assert!(records.next().is_none());
    assert!(worker.join());
}

#[test]
fn authenticated_doq_over_ipv4_and_ipv6_when_configured() {
    use crate::dns::RecordType;
    quic_dns_fixture_query(
        SocketAddr::from(([127, 0, 0, 1], 0)),
        QuicVersion::V1,
        RecordType::A,
    );
    quic_dns_fixture_query(loopback(0), QuicVersion::V1, RecordType::Aaaa);
    quic_dns_fixture_query(loopback(0), QuicVersion::V2, RecordType::Https);
}

#[derive(Default)]
struct LocalRace {
    started: Vector<SocketAddr>,
    replaced: Option<mrml_runtime::Shared<core::sync::atomic::AtomicBool>>,
}

impl crate::happy_eyeballs::DirectRoutePolicy for LocalRace {
    fn network_is_current(&mut self) -> bool {
        self.replaced.as_ref().is_none_or(|replaced| {
            !replaced.load(core::sync::atomic::Ordering::Acquire)
        })
    }
    fn permits_endpoint(
        &mut self,
        _origin: &Url,
        endpoint: SocketAddr,
        _transport: crate::happy_eyeballs::DirectTransport,
    ) -> bool {
        if !self.started.contains(&endpoint) {
            self.started.push(endpoint);
        }
        endpoint.ip().is_loopback()
    }
    fn prefer_ipv6(&self) -> bool {
        true
    }
    fn ipv4_route_available(&self, address: core::net::Ipv4Addr) -> bool {
        address.is_loopback()
    }
    fn nat64_prefix(&self) -> Option<crate::happy_eyeballs::Nat64Prefix> {
        None
    }
}

fn race_resolver(
    config: TlsServerConfig,
    alpn: &'static [u8],
) -> (
    mrml_runtime::Shared<crate::dns::EncryptedResolver>,
    mrml_runtime::JoinHandle,
) {
    race_resolver_with(config, alpn, RaceDnsFixture::Ordinary)
}

#[derive(Clone)]
enum RaceDnsFixture {
    Ordinary,
    ReplaceRouteWhilePending(mrml_runtime::Shared<core::sync::atomic::AtomicBool>),
    AdvertiseEch,
}

fn race_resolver_with(
    config: TlsServerConfig,
    alpn: &'static [u8],
    fixture: RaceDnsFixture,
) -> (
    mrml_runtime::Shared<crate::dns::EncryptedResolver>,
    mrml_runtime::JoinHandle,
) {
    let listener = TcpListener::bind_address(loopback(0)).unwrap();
    race_resolver_on_listener(listener, config, alpn, fixture)
}

fn race_resolver_on_listener(
    listener: TcpListener,
    config: TlsServerConfig,
    alpn: &'static [u8],
    fixture: RaceDnsFixture,
) -> (
    mrml_runtime::Shared<crate::dns::EncryptedResolver>,
    mrml_runtime::JoinHandle,
) {
    use core::sync::atomic::{AtomicUsize, Ordering};
    let port = listener.local_port().unwrap();
    let worker = spawn_joinable(move || {
        let config = mrml_runtime::Shared::new(config);
        let answered = mrml_runtime::Shared::new(AtomicUsize::new(0));
        let mut handlers = Vector::new();
        for _ in 0..3 {
            let connection = listener.accept().unwrap();
            let config = config.clone();
            let answered = answered.clone();
            let fixture = fixture.clone();
            handlers.push(spawn_joinable(move || {
                let mut tls = TlsServerStream::accept(connection, &config).unwrap();
                let mut wire = [0u8; 1024];
                let mut used = 0;
                let end = loop {
                    let count = tls.read(&mut wire[used..]).unwrap();
                    assert!(count > 0);
                    used += count;
                    if let Some(head) = wire[..used].windows(4).position(|bytes| bytes == b"\r\n\r\n") {
                        break head + 4;
                    }
                };
                let head = core::str::from_utf8(&wire[..end]).unwrap();
                assert!(head.starts_with("POST /race-dns HTTP/1.1\r\nHost: localhost:"));
                let length: usize = head.lines().find_map(|line| line.strip_prefix("Content-Length: "))
                    .unwrap().parse().unwrap();
                while used < end + length {
                    let count = tls.read(&mut wire[used..end + length]).unwrap();
                    assert!(count > 0);
                    used += count;
                }
                let mut reply = Vector::new();
                reply.try_extend_from_slice(&wire[end..end + length]).unwrap();
                let kind = reply[length - 3];
                assert!(matches!(kind, 1 | 28 | 65));
                if let RaceDnsFixture::ReplaceRouteWhilePending(replaced) = &fixture {
                    // Hold all three authenticated queries open without DNS
                    // answers until the route owner invalidates this operation.
                    if answered.fetch_add(1, Ordering::AcqRel) == 2 {
                        replaced.store(true, Ordering::Release);
                    }
                    tls.set_application_io_timeout_millis(2_000).unwrap();
                    assert!(!matches!(tls.read(&mut [0; 1]), Ok(1..)));
                    return;
                }
                let advertises_ech = matches!(fixture, RaceDnsFixture::AdvertiseEch);
                let finish_last = if advertises_ech { 65 } else { 1 };
                if kind == finish_last {
                    let start = mrml_runtime::Instant::now();
                    while answered.load(Ordering::Acquire) < 2 {
                        assert!(start.elapsed() < core::time::Duration::from_secs(4));
                        mrml_runtime::sleep_millis(1);
                    }
                }
                let mut service = Vector::new();
                // Target localhost explicitly because the HTTPS QNAME is port-prefixed.
                service.try_extend_from_slice(b"\0\x01\x09localhost\0\0\x01\0").unwrap();
                service.push((alpn.len() + 1) as u8);
                service.push(alpn.len() as u8);
                service.try_extend_from_slice(alpn).unwrap();
                service.try_extend_from_slice(b"\0\x02\0\0").unwrap();
                if advertises_ech {
                    // One opaque, unsupported ECHConfig version in a well-formed list.
                    service.try_extend_from_slice(b"\0\x05\0\x07\0\x05\x0a\x0a\0\x01\0").unwrap();
                }
                let v6 = Ipv6Addr::LOCALHOST.octets();
                let rr = match kind {
                    1 => &b"\x7f\0\0\x01"[..],
                    28 => &v6[..],
                    65 => &service[..],
                    _ => unreachable!(),
                };
                reply[2..4].copy_from_slice(&[0x81, 0x80]);
                reply[7] = 1;
                reply.try_extend_from_slice(&[0xc0, 0x0c, 0, kind, 0, 1, 0, 0, 0, 60, 0, rr.len() as u8]).unwrap();
                reply.try_extend_from_slice(rr).unwrap();
                let head = mrml_runtime::mrml_format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/dns-message\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    reply.len()
                );
                tls.write_all(head.as_bytes()).unwrap();
                tls.write_all(&reply).unwrap();
                if kind != finish_last {
                    answered.fetch_add(1, Ordering::Release);
                }
            }).ok().unwrap());
        }
        for handler in handlers {
            assert!(handler.join());
        }
    }).ok().unwrap();
    let url = mrml_runtime::mrml_format!("https://localhost:{port}/race-dns");
    let resolver = crate::dns::DohResolver::new(&url, loopback(port)).unwrap();
    (
        mrml_runtime::Shared::new(crate::dns::EncryptedResolver::Https(resolver)),
        worker,
    )
}

#[test]
fn direct_happy_eyeballs_retires_pending_doh_after_route_replacement() {
    use crate::happy_eyeballs::HappyEyeballsError;
    use core::sync::atomic::{AtomicBool, Ordering};

    let replaced = mrml_runtime::Shared::new(AtomicBool::new(false));
    let (resolver, worker) = race_resolver_with(
        fixture().expect("disposable localhost fixture"),
        b"http/1.1",
        RaceDnsFixture::ReplaceRouteWhilePending(replaced.clone()),
    );
    let mut route = LocalRace {
        replaced: Some(replaced.clone()),
        ..LocalRace::default()
    };
    let result = Client::new().get_happy_eyeballs(
        "https://localhost/pending-dns",
        &[],
        resolver,
        &mut route,
        core::time::Duration::from_secs(6),
    );
    assert!(matches!(result, Err(HappyEyeballsError::NetworkChanged)));
    assert!(replaced.load(Ordering::Acquire));
    assert!(route.started.is_empty());
    assert!(worker.join());
}

#[test]
fn direct_happy_eyeballs_rejects_advertised_ech_before_endpoint_admission() {
    use crate::happy_eyeballs::HappyEyeballsError;

    let (resolver, worker) = race_resolver_with(
        fixture().expect("disposable localhost fixture"),
        b"http/1.1",
        RaceDnsFixture::AdvertiseEch,
    );
    let mut route = LocalRace::default();
    let result = Client::new().get_happy_eyeballs(
        "https://localhost/ech-policy",
        &[],
        resolver,
        &mut route,
        core::time::Duration::from_secs(6),
    );
    assert!(matches!(result, Err(HappyEyeballsError::UnsupportedService)));
    assert!(route.started.is_empty());
    assert!(worker.join());
}

#[test]
fn direct_happy_eyeballs_get_cancels_ipv6_and_uses_authenticated_ipv4_when_configured() {
    use crate::happy_eyeballs::DirectResponse;
    let Some(config) = fixture() else { return };
    let loser = TcpListener::bind_address(loopback(0)).unwrap();
    let port = loser.local_port().unwrap();
    let winner = TcpListener::bind([127, 0, 0, 1], port).unwrap();
    let (resolver, dns) = race_resolver(fixture().unwrap(), b"http/1.1");
    let v6 = spawn_joinable(move || {
        let mut tcp = loser.accept().unwrap();
        tcp.set_read_timeout_millis(5_000).unwrap();
        let mut hello = [0; 5];
        tcp.read_exact(&mut hello).unwrap();
        assert_eq!(hello[0], 22);
        // Receive the rest of the sole ClientHello, then expect EOF after the
        // authenticated other endpoint wins. This side never offers TLS.
        let mut body = [0u8; 4096];
        let length = u16::from_be_bytes([hello[3], hello[4]]) as usize;
        tcp.read_exact(&mut body[..length]).unwrap();
        assert_eq!(tcp.read(&mut hello), Ok(0));
    })
    .ok()
    .unwrap();
    let v4 = spawn_joinable(move || {
        let config = config.with_protocols(&["http/1.1"]).unwrap();
        let mut tls = TlsServerStream::accept(winner.accept().unwrap(), &config).unwrap();
        let mut request = [0; 1024];
        let length = tls.read(&mut request).unwrap();
        assert!(request[..length].starts_with(b"GET /race HTTP/1.1\r\nHost: localhost:"));
        tls.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
            .unwrap();
    })
    .ok()
    .unwrap();

    let url = mrml_runtime::mrml_format!("https://localhost:{port}/race");
    let mut route = LocalRace::default();
    let response = Client::new()
        .get_happy_eyeballs(
            &url,
            &[],
            resolver,
            &mut route,
            core::time::Duration::from_secs(6),
        )
        .unwrap();
    let DirectResponse::Http1(mut response) = response else {
        panic!("expected TCP HTTP/1.1")
    };
    assert_eq!(response.status, 200);
    assert_eq!(&response.read_to_end(2).unwrap()[..], b"ok");
    assert_eq!(route.started.len(), 2);
    assert!(route.started[0].is_ipv6());
    assert!(route.started[1].is_ipv4());
    assert!(v6.join());
    assert!(v4.join());
    assert!(dns.join());
}

#[test]
fn direct_happy_eyeballs_get_uses_quic_only_https_service_when_configured() {
    use crate::happy_eyeballs::DirectResponse;
    let Some(config) = fixture() else { return };
    let config = config.with_protocols(&["h3"]).unwrap();
    let listener = QuicServerListener::bind_address(loopback(0)).unwrap();
    let port = listener.local_port().unwrap();
    let (resolver, dns) = race_resolver(fixture().unwrap(), b"h3");
    let server = spawn_joinable(move || {
        let mut h3 = Http3ServerConnection::accept(listener, &config).unwrap();
        let (id, request) = h3.next_request().unwrap();
        assert_eq!(request.target, "/race");
        assert_eq!(
            request.authority,
            mrml_runtime::mrml_format!("localhost:{port}")
        );
        h3.respond(id, 200, &[], b"h3").unwrap();
    })
    .ok()
    .unwrap();
    let url = mrml_runtime::mrml_format!("https://localhost:{port}/race");
    let mut route = LocalRace::default();
    let response = Client::new()
        .get_happy_eyeballs(
            &url,
            &[],
            resolver,
            &mut route,
            core::time::Duration::from_secs(6),
        )
        .unwrap();
    let DirectResponse::Http3(response) = response else {
        panic!("expected authenticated HTTP/3")
    };
    assert_eq!(response.status, 200);
    assert_eq!(&response.body[..], b"h3");
    assert!(server.join());
    assert!(dns.join());
}

#[test]
fn direct_happy_eyeballs_get_negotiates_http2_when_configured() {
    use crate::happy_eyeballs::DirectResponse;
    let Some(config) = fixture() else { return };
    let config = config.with_protocols(&["h2"]).unwrap();
    let listener = TcpListener::bind_address(loopback(0)).unwrap();
    let port = listener.local_port().unwrap();
    let (resolver, dns) = race_resolver(fixture().unwrap(), b"h2");
    let (done, finished) = mrml_runtime::blocking_channel(1);
    let server = spawn_joinable(move || {
        let tls = TlsServerStream::accept(listener.accept().unwrap(), &config).unwrap();
        let mut h2 = Http2ServerConnection::accept(tls).unwrap();
        let (id, request) = h2.next_request().unwrap();
        assert_eq!(request.target, "/race");
        assert_eq!(
            request.authority,
            mrml_runtime::mrml_format!("localhost:{port}")
        );
        h2.respond(id, 200, &[], b"h2").unwrap();
        finished.recv().unwrap();
    })
    .ok()
    .unwrap();
    let url = mrml_runtime::mrml_format!("https://localhost:{port}/race");
    let mut route = LocalRace::default();
    let response = Client::new()
        .get_happy_eyeballs(
            &url,
            &[],
            resolver,
            &mut route,
            core::time::Duration::from_secs(6),
        )
        .unwrap();
    let DirectResponse::Http2(response) = response else {
        panic!("expected authenticated HTTP/2")
    };
    assert_eq!(response.status, 200);
    assert_eq!(&response.body[..], b"h2");
    done.send(()).unwrap();
    assert!(server.join());
    assert!(dns.join());
}

#[test]
fn direct_happy_eyeballs_discards_authenticated_connection_when_route_is_replaced() {
    direct_happy_eyeballs_closes_before_dispatch(false);
}

#[test]
fn direct_happy_eyeballs_observes_deadline_after_final_route_check() {
    direct_happy_eyeballs_closes_before_dispatch(true);
}

fn direct_happy_eyeballs_closes_before_dispatch(verify_deadline: bool) {
    use crate::happy_eyeballs::{
        DirectRoutePolicy, DirectTransport, HappyEyeballsError, Nat64Prefix,
    };

    struct FinalRouteCheck {
        admissions: usize,
        delay: Option<u32>,
    }

    impl DirectRoutePolicy for FinalRouteCheck {
        fn network_is_current(&mut self) -> bool {
            self.delay.is_some() || self.admissions < 3
        }

        fn permits_endpoint(
            &mut self,
            _origin: &Url,
            endpoint: SocketAddr,
            transport: DirectTransport,
        ) -> bool {
            if endpoint.ip() != IpAddr::V6(Ipv6Addr::LOCALHOST) || transport != DirectTransport::Tcp
            {
                return false;
            }
            self.admissions += 1;
            if self.admissions == 3
                && let Some(delay) = self.delay
            {
                mrml_runtime::sleep_millis(delay);
            }
            true
        }

        fn prefer_ipv6(&self) -> bool {
            true
        }

        fn ipv4_route_available(&self, _address: core::net::Ipv4Addr) -> bool {
            true
        }

        fn nat64_prefix(&self) -> Option<Nat64Prefix> {
            None
        }
    }

    use core::net::IpAddr;
    let Some(config) = fixture() else { return };
    let config = config.with_protocols(&["http/1.1"]).unwrap();
    let listener = TcpListener::bind_address(loopback(0)).unwrap();
    let port = listener.local_port().unwrap();
    let (resolver, dns) = race_resolver(fixture().unwrap(), b"http/1.1");
    let server = spawn_joinable(move || {
        let mut tls = TlsServerStream::accept(listener.accept().unwrap(), &config).unwrap();
        tls.set_application_io_timeout_millis(1_000).unwrap();
        let mut bytes = [0; 128];
        assert!(
            !matches!(tls.read(&mut bytes), Ok(1..)),
            "retired route received HTTP bytes"
        );
    })
    .ok()
    .unwrap();

    let url = mrml_runtime::mrml_format!("https://localhost:{port}/route-replaced");
    let timeout = core::time::Duration::from_secs(4);
    let mut route = FinalRouteCheck {
        admissions: 0,
        delay: verify_deadline.then_some(4_050),
    };
    let expected = if verify_deadline {
        HappyEyeballsError::Deadline
    } else {
        HappyEyeballsError::NetworkChanged
    };
    let result = Client::new().get_happy_eyeballs(&url, &[], resolver, &mut route, timeout);
    assert!(matches!(result, Err(error) if error == expected));
    assert_eq!(route.admissions, 3);
    assert!(server.join());
    assert!(dns.join());
}
