use super::*;
use core::net::{Ipv6Addr, SocketAddr, SocketAddrV6};
use mrml_runtime::{TcpListener, read_file, spawn_joinable};
use mrml_tls::{TlsServerConfig, TlsServerStream};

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
