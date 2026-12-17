use std::fs;
use std::io::{self, Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpStream};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use mrml_acme::{
    AcmeIdentifier, AcmeUrl, ChallengeKind, ChallengeLifecycle, ChallengeToken, DnsIdentifier,
    JwkThumbprint, MAX_KEY_AUTHORIZATION, write_key_authorization,
};
use mrml_certificate::HostedHttp01Challenge;
use mrml_runtime::TcpListener;

const HOST: &str = "challenge.example.invalid";
const CHALLENGE_PATH: &str = "/.well-known/acme-challenge/routing-fixture-token";
const STATE: &str = "/fixture-state";
const EDGE_PORT: u16 = 8080;
const NGINX: &str = "/opt/gitlab/embedded/sbin/nginx";

fn require(ok: bool, label: &'static str) -> io::Result<()> {
    if ok { Ok(()) } else { Err(io::Error::other(label)) }
}

fn configure(edge: SocketAddr, backend: Option<SocketAddr>) -> io::Result<()> {
    let challenge = match backend {
        Some(port) => format!("
          proxy_http_version 1.1;
          proxy_pass_request_headers off;
          proxy_pass_request_body off;
          proxy_set_header Host $http_host;
          proxy_set_header Content-Length \"\";
          proxy_set_header Connection close;
          proxy_connect_timeout 2s;
          proxy_read_timeout 2s;
          proxy_pass http://{port};"),
        None => "return 404;".to_owned(),
    };
    let conf = format!("
      daemon off;
      worker_processes 1;
      pid {STATE}/nginx.pid;
      error_log {STATE}/nginx.log notice;
      events {{ worker_connections 32; }}
      http {{
        access_log off;
        client_body_temp_path {STATE}/client_body;
        proxy_temp_path {STATE}/proxy;
        fastcgi_temp_path {STATE}/fastcgi;
        uwsgi_temp_path {STATE}/uwsgi;
        scgi_temp_path {STATE}/scgi;
        server {{
          listen {edge} default_server;
          server_name _;
          return 404;
        }}
        server {{
          listen {edge};
          server_name {HOST};
          location ^~ /.well-known/acme-challenge/ {{ {challenge} }}
          location = /service {{ return 200 \"ordinary-fixture\"; }}
          location / {{ return 404; }}
        }}
      }}");
    fs::write(format!("{STATE}/candidate.conf"), conf)?;
    fs::rename(format!("{STATE}/candidate.conf"), format!("{STATE}/nginx.conf"))?;
    nginx_status(&["-t"])
}

fn nginx() -> Command {
    let mut command = Command::new(NGINX);
    command.env_clear().args(["-p", "/fixture-state/", "-c", "/fixture-state/nginx.conf",
        "-e", "/fixture-state/nginx.log"]);
    command
}

fn nginx_status(args: &[&str]) -> io::Result<()> {
    require(nginx().args(args).stdin(Stdio::null()).status()?.success(), "nginx operation failed")
}

fn get(endpoint: SocketAddr, host: &str, path: &str) -> io::Result<(u16, Vec<u8>)> {
    let mut socket = TcpStream::connect_timeout(&endpoint, Duration::from_secs(2))?;
    socket.set_read_timeout(Some(Duration::from_secs(2)))?;
    socket.set_write_timeout(Some(Duration::from_secs(2)))?;
    write!(socket, "GET {path} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n")?;
    let mut response = Vec::new();
    socket.take(8192).read_to_end(&mut response)?;
    let boundary = response.windows(4).position(|part| part == b"\r\n\r\n")
        .ok_or(io::Error::other("bad HTTP framing"))?;
    let head = std::str::from_utf8(&response[..boundary]).map_err(io::Error::other)?;
    let status = head.split_ascii_whitespace().nth(1).ok_or(io::Error::other("missing status"))?
        .parse().map_err(io::Error::other)?;
    Ok((status, response[boundary + 4..].to_vec()))
}

fn wait_edge(endpoint: SocketAddr, host: &str, path: &str, status: u16) -> io::Result<Vec<u8>> {
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        if let Ok((seen, body)) = get(endpoint, host, path) {
            if seen == status { return Ok(body); }
        }
        if Instant::now() >= deadline { return Err(io::Error::other("edge response deadline")); }
        std::thread::sleep(Duration::from_millis(50));
    }
}

fn stop(child: &mut Child) -> io::Result<()> {
    nginx_status(&["-s", "quit"])?;
    let deadline = Instant::now() + Duration::from_secs(3);
    loop {
        if let Some(status) = child.try_wait()? { return require(status.success(), "nginx exit"); }
        if Instant::now() >= deadline { return Err(io::Error::other("nginx stop deadline")); }
        std::thread::sleep(Duration::from_millis(50));
    }
}

fn run_family(ip: IpAddr, family: &str) -> io::Result<()> {
    let endpoint = SocketAddr::new(ip, EDGE_PORT);
    let probe = std::net::TcpListener::bind(SocketAddr::new(ip, 0))
        .map_err(|error| io::Error::other(format!("{family} loopback bind: {error}")))?;
    drop(probe);

    let identifier = DnsIdentifier::parse(HOST, false).unwrap();
    let token = ChallengeToken::parse("routing-fixture-token").unwrap();
    let thumbprint = JwkThumbprint([0x35; 32]);
    let mut authorization = [0; MAX_KEY_AUTHORIZATION];
    let count = write_key_authorization(&token, thumbprint, &mut authorization).unwrap();
    let expected = &authorization[..count];
    let lifecycle = ChallengeLifecycle::new(
        1, &AcmeUrl::parse("https://local-ca.invalid/acme/order/1", false).unwrap(),
        &AcmeUrl::parse("https://local-ca.invalid/acme/authz/1", false).unwrap(),
        AcmeIdentifier::Dns(identifier), ChallengeKind::Http01, token, thumbprint, 10, 20, 1,
    ).unwrap();
    let publisher = HostedHttp01Challenge::new(lifecycle.request, expected).unwrap();
    let listener = TcpListener::bind_address(SocketAddr::new(ip, 0))
        .map_err(|error| io::Error::other(format!("{family} responder bind: {error}")))?;
    let upstream = SocketAddr::new(ip, listener.local_port().map_err(io::Error::other)?);
    configure(endpoint, Some(upstream))?;
    let responder = std::thread::spawn(move || {
        assert_eq!(publisher.serve_one(&listener, 15), Ok(true));
        assert_eq!(publisher.serve_one(&listener, 15), Ok(false));
    });
    let mut edge = nginx().stdin(Stdio::null()).spawn()?;
    let trial = (|| -> io::Result<()> {
        let ordinary = wait_edge(endpoint, HOST, "/service", 200)?;
        require(ordinary == b"ordinary-fixture", "ordinary route response")?;
        require(get(endpoint, "neighbor.example.invalid", CHALLENGE_PATH)?.0 == 404,
            "neighbor host reached the challenge")?;
        require(get(endpoint, HOST, "/")?.0 == 404, "unrelated path routed")?;
        let (status, body) = get(endpoint, HOST, CHALLENGE_PATH)?;
        require(status == 200 && body == expected, "exact challenge response")?;
        let (status, body) = get(endpoint, HOST, "/.well-known/acme-challenge/unpublished-token")?;
        require(status == 404 && body.is_empty(), "unpublished challenge token response")?;
        responder.join().map_err(|_| io::Error::other("responder failed"))?;
        configure(endpoint, None)?;
        nginx_status(&["-s", "reload"])?;
        let body = wait_edge(endpoint, HOST, CHALLENGE_PATH, 404)?;
        require(!body.windows(expected.len()).any(|part| part == expected), "stale challenge material")?;
        require(get(endpoint, HOST, "/service")? == (200, ordinary),
            "ordinary route changed after withdrawal")?;
        println!("{family}: exact host/path/body passed; neighbor and route withdrawal refused; ordinary service unchanged");
        Ok(())
    })();
    let stopped = stop(&mut edge);
    if stopped.is_err() && edge.try_wait()?.is_none() { edge.kill()?; edge.wait()?; }
    trial.and(stopped)
}

fn main() -> io::Result<()> {
    run_family(Ipv4Addr::LOCALHOST.into(), "IPv4")?;
    run_family(Ipv6Addr::LOCALHOST.into(), "IPv6")
}
