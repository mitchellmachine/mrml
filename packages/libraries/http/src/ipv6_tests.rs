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
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
            .unwrap();
    }) else {
        panic!("IPv6 HTTP/1.1 test listener failed")
    };
    let url = mrml_runtime::mrml_format!("https://localhost:{port}/ipv6");
    let mut response = Client::new()
        .get_endpoint(&url, loopback(port), &[])
        .unwrap();
    assert_eq!(response.status, 200);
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
