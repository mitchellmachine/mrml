#![no_std]

use core::fmt;
use mrml_runtime::{Text, Vector};
use mrml_tls::TlsClientStream;

mod address_selection;
mod crlset_update;
pub mod happy_eyeballs;
mod direct_socket;
mod http2;
mod http3;
mod huffman;
mod quic;
mod quic_connection;
mod quic_endpoint;
mod quic_retry;
mod tor_h2;

pub use crlset_update::{
    CHROMIUM_COMPONENT_UPDATE_URL, CHROMIUM_CRLSET_COMPONENT_ID,
    CHROMIUM_CRLSET_COMPONENT_SPKI_SHA256, ChromiumCrlSetPackage, ChromiumCrlSetUpdater,
};
pub use http2::{
    HTTP2_CLIENT_PREFACE, Http2Client, Http2ClientConnection, Http2ConnectionState, Http2Frame,
    Http2FrameKind, Http2Response, Http2Server, Http2ServerConnection,
};
pub use http3::{
    Http3Client, Http3ClientConnection, Http3ConnectionState, Http3Frame, Http3FrameKind,
    Http3RequestStreamState, Http3Response, Http3Server, Http3ServerConnection, Http3StreamPhase,
    Http3WorkerPool, PreparedHttp3Response,
};
pub use quic::{
    HandshakePacket, InitialPacket, QuicConnectionPhase, QuicConnectionState, QuicError, QuicFrame,
    QuicInitialKeys, QuicPacketSpace, QuicRecovery, QuicRole, QuicStreamAssembler, RetryPacket,
    QuicTransportParameters, QuicVersion, SentPacket, ShortPacket, initial_source_id, initial_token,
};
pub use quic_connection::{QuicClientConnection, QuicConnection, QuicServerListener};
pub use quic_endpoint::{
    QuicAdmittedHandshake, QuicConnectionHandle, QuicEndpointDatagram, QuicEndpointMetrics,
    QuicEndpointPacketDisposition, QuicEndpointRoute, QuicInitialAdmission,
    NoQuicEndpointResources, QuicEndpointResources, QuicEndpointWork,
    QuicPathClassification, QuicServerEndpoint,
};
pub use quic_retry::{
    QuicAdmissionController, QuicAdmissionDecision, QuicRetryKey, QuicRetryPurpose,
    QuicRetryTokenManager,
};

pub use tor_h2::{TorH2Error, TorH2Policy, TorH2RecordIo, run_admitted_tor_h2};

const MAX_HEADER: usize = 64 * 1024;
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum HttpError {
    InvalidUrl,
    UnsupportedScheme,
    InvalidResponse,
    HeaderTooLarge,
    BodyTooLarge,
    RedirectLimit,
    Tls,
    TlsRecord,
    TlsAuthentication,
    TlsHandshake,
    TlsCertificate,
    TlsTransport,
    Io,
    Allocation,
}
impl fmt::Display for HttpError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::InvalidUrl => "invalid URL",
            Self::UnsupportedScheme => "only HTTPS URLs are supported",
            Self::InvalidResponse => "invalid HTTP response",
            Self::HeaderTooLarge => "HTTP headers exceed limit",
            Self::BodyTooLarge => "HTTP body exceeds limit",
            Self::RedirectLimit => "HTTP redirect limit exceeded",
            Self::Tls => "HTTPS transport failed",
            Self::TlsRecord => "invalid TLS record",
            Self::TlsAuthentication => "TLS record authentication failed",
            Self::TlsHandshake => "TLS handshake failed",
            Self::TlsCertificate => "TLS certificate validation failed",
            Self::TlsTransport => "TLS socket transport failed",
            Self::Io => "HTTP I/O failed",
            Self::Allocation => "HTTP allocation failed",
        })
    }
}
impl core::error::Error for HttpError {}

/// Caller-owned destination for an HTTP response body. Implementations must
/// apply their own durable-storage and size policy; transport flow-control
/// credit is returned only after `write` succeeds.
pub trait ResponseBodySink {
    fn write(&mut self, bytes: &[u8]) -> Result<(), HttpError>;
}

/// Caller-owned source for a bounded HTTP request body. `remaining` is exact
/// and monotonically decreases; returning zero while bytes remain fails the
/// request rather than being treated as an implicit end-of-stream.
pub trait RequestBodySource {
    fn remaining(&self) -> u64;
    fn read(&mut self, output: &mut [u8]) -> Result<usize, HttpError>;
}

pub(crate) fn read_request_body_chunk(
    source: &mut dyn RequestBodySource,
    output: &mut [u8],
    remaining: u64,
) -> Result<usize, HttpError> {
    if output.is_empty() || output.len() as u64 > remaining {
        return Err(HttpError::Io);
    }
    let count = source.read(output)?;
    if count == 0
        || count > output.len()
        || source.remaining() != remaining.saturating_sub(count as u64)
    {
        return Err(HttpError::Io);
    }
    Ok(count)
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Url {
    pub host: Text,
    pub port: u16,
    pub target: Text,
}
impl Url {
    pub fn parse(input: &str) -> Result<Self, HttpError> {
        let prefix = input.get(..8);
        if !prefix.is_some_and(|prefix| prefix.eq_ignore_ascii_case("https://")) {
            return Err(if input.contains("://") {
                HttpError::UnsupportedScheme
            } else {
                HttpError::InvalidUrl
            });
        }
        let rest = &input[8..];
        let split = rest.find(['/', '?', '#']).unwrap_or(rest.len());
        let authority = &rest[..split];
        if authority.is_empty() || authority.contains(['@', '[', ']']) {
            return Err(HttpError::InvalidUrl);
        }
        let (mut host, mut port) = (authority, 443);
        if let Some(colon) = authority.rfind(':') {
            host = &authority[..colon];
            port = authority[colon + 1..]
                .parse()
                .map_err(|_| HttpError::InvalidUrl)?;
            if port == 0 {
                return Err(HttpError::InvalidUrl);
            }
        }
        if host.is_empty()
            || !host.is_ascii()
            || host.len() > 253
            // TLS verifies DNS identities, not IP-address certificate SANs.
            || host.parse::<core::net::Ipv4Addr>().is_ok()
            || host.split('.').any(|label| {
                label.is_empty()
                    || label.len() > 63
                    || label.starts_with('-')
                    || label.ends_with('-')
                    || !label
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b == b'-')
            })
        {
            return Err(HttpError::InvalidUrl);
        }
        let path = &rest[split..];
        if path.contains('#') {
            return Err(HttpError::InvalidUrl);
        }
        let target = if path.is_empty() {
            Text::from("/")
        } else if path.starts_with('?') {
            let mut t = Text::from("/");
            t.push_str(path);
            t
        } else {
            path.into()
        };
        if !valid_target(&target) {
            return Err(HttpError::InvalidUrl);
        }
        Ok(Self {
            host: Text::from(host).to_ascii_lowercase(),
            port,
            target,
        })
    }
    pub fn authority(&self) -> Text {
        if self.port == 443 {
            self.host.clone()
        } else {
            mrml_runtime::mrml_format!("{}:{}", self.host, self.port)
        }
    }
    pub fn resolve(&self, location: &str) -> Result<Self, HttpError> {
        let reference = location
            .split_once('#')
            .map_or(location, |(target, _)| target);
        if reference.len() > MAX_TARGET + 8 + 253 + 6 {
            return Err(HttpError::InvalidUrl);
        }
        if reference
            .get(..8)
            .is_some_and(|s| s.eq_ignore_ascii_case("https://"))
        {
            let mut url = Self::parse(reference)?;
            url.target = normalize_redirect_target(&url.target)?;
            return Ok(url);
        }
        if reference.starts_with("//") {
            let mut absolute = Text::try_from_str("https:").map_err(|_| HttpError::Allocation)?;
            absolute
                .try_push_str(reference)
                .map_err(|_| HttpError::Allocation)?;
            let mut url = Self::parse(&absolute)?;
            url.target = normalize_redirect_target(&url.target)?;
            return Ok(url);
        }

        let path = reference
            .split_once('?')
            .map_or(reference, |(path, _)| path);
        if path
            .split('/')
            .next()
            .is_some_and(|segment| segment.contains(':'))
        {
            return Err(HttpError::UnsupportedScheme);
        }
        let base_path = self.target.split('?').next().unwrap_or("/");
        let target = if reference.is_empty() {
            self.target.clone()
        } else if path.is_empty() {
            let mut target = Text::try_from_str(base_path).map_err(|_| HttpError::Allocation)?;
            target
                .try_push_str(reference)
                .map_err(|_| HttpError::Allocation)?;
            target
        } else {
            let directory = if path.starts_with('/') {
                ""
            } else {
                base_path
                    .rsplit_once('/')
                    .map_or("/", |(parent, _)| &base_path[..parent.len() + 1])
            };
            if directory.len() + reference.len() > MAX_TARGET {
                return Err(HttpError::InvalidUrl);
            }
            let mut merged = Text::try_from_str(directory).map_err(|_| HttpError::Allocation)?;
            merged
                .try_push_str(reference)
                .map_err(|_| HttpError::Allocation)?;
            normalize_redirect_target(&merged)?
        };
        if !valid_target(&target) {
            return Err(HttpError::InvalidUrl);
        }
        Ok(Self {
            host: self.host.clone(),
            port: self.port,
            target,
        })
    }
}

// Normalize complete path segments only. Escaped octets and the query remain
// opaque, and repeated slashes retain their empty path segments.
fn normalize_redirect_target(target: &str) -> Result<Text, HttpError> {
    if !valid_target(target) {
        return Err(HttpError::InvalidUrl);
    }
    let (path, query) = target
        .split_once('?')
        .map_or((target, None), |(p, q)| (p, Some(q)));
    let mut result = Vector::new();
    let mut segments = path[1..].split('/').peekable();
    while let Some(segment) = segments.next() {
        match segment {
            "." | ".." => {
                if segment == ".."
                    && let Some(slash) = result.iter().rposition(|b| *b == b'/')
                {
                    result.truncate(slash);
                }
                if segments.peek().is_none() {
                    result.try_push(b'/').map_err(|_| HttpError::Allocation)?;
                }
            }
            _ => {
                result.try_push(b'/').map_err(|_| HttpError::Allocation)?;
                result
                    .try_extend_from_slice(segment.as_bytes())
                    .map_err(|_| HttpError::Allocation)?;
            }
        }
    }
    if let Some(query) = query {
        result.try_push(b'?').map_err(|_| HttpError::Allocation)?;
        result
            .try_extend_from_slice(query.as_bytes())
            .map_err(|_| HttpError::Allocation)?;
    }
    Text::try_from_utf8(result).map_err(|_| HttpError::InvalidUrl)
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Header {
    pub name: Text,
    pub value: Text,
}

/// A transport-independent request decoded from an HTTP/2 or HTTP/3 stream.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RequestHead {
    pub method: Text,
    pub scheme: Text,
    pub authority: Text,
    pub target: Text,
    pub headers: Vector<Header>,
}

/// A transport-independent response decoded from an HTTP/2 or HTTP/3 stream.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ResponseHead {
    pub status: u16,
    pub headers: Vector<Header>,
}
const MAX_INFORMATIONAL_RESPONSES: usize = 8;

// No connection upgrades in this client profile. Only the final head is
// exposed to callers; interim fields cannot change body framing.
fn final_response_status(
    status: u16,
    end_stream: bool,
    interim: &mut usize,
) -> Result<bool, HttpError> {
    match status {
        200..=599 => Ok(true),
        100..=199 if status != 101 && !end_stream && *interim < MAX_INFORMATIONAL_RESPONSES => {
            *interim += 1;
            Ok(false)
        }
        _ => Err(HttpError::InvalidResponse),
    }
}

enum Framing {
    Length(u64),
    Chunked { remaining: usize, finished: bool },
    Close,
}
pub struct Response {
    stream: TlsClientStream,
    pending: Vector<u8>,
    position: usize,
    pub status: u16,
    pub headers: Vector<Header>,
    framing: Framing,
    read: u64,
}
impl Response {
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|h| h.name.eq_ignore_ascii_case(name))
            .map(|h| h.value.as_str())
    }
    fn raw(&mut self, out: &mut [u8]) -> Result<usize, HttpError> {
        if self.position < self.pending.len() {
            let n = out.len().min(self.pending.len() - self.position);
            out[..n].copy_from_slice(&self.pending[self.position..self.position + n]);
            self.position += n;
            if self.position == self.pending.len() {
                self.pending.clear();
                self.position = 0
            }
            return Ok(n);
        }
        self.stream.read(out).map_err(|_| HttpError::Tls)
    }
    fn raw_exact(&mut self, mut out: &mut [u8]) -> Result<(), HttpError> {
        while !out.is_empty() {
            let n = self.raw(out)?;
            if n == 0 {
                return Err(HttpError::InvalidResponse);
            }
            out = &mut out[n..]
        }
        Ok(())
    }
    fn line(&mut self) -> Result<Text, HttpError> {
        let mut line = Vector::new();
        loop {
            let mut byte = [0];
            self.raw_exact(&mut byte)?;
            line.try_push(byte[0]).map_err(|_| HttpError::Allocation)?;
            if line.len() > 8192 {
                return Err(HttpError::InvalidResponse);
            }
            if line.ends_with(b"\r\n") {
                line.truncate(line.len() - 2);
                return Text::try_from_str(
                    core::str::from_utf8(&line).map_err(|_| HttpError::InvalidResponse)?,
                )
                .map_err(|_| HttpError::Allocation);
            }
        }
    }
    pub fn read(&mut self, out: &mut [u8]) -> Result<usize, HttpError> {
        if out.is_empty() {
            return Ok(0);
        }
        let mut framing = core::mem::replace(&mut self.framing, Framing::Close);
        let result = self.read_framed(out, &mut framing);
        self.framing = framing;
        result
    }
    fn read_framed(&mut self, out: &mut [u8], framing: &mut Framing) -> Result<usize, HttpError> {
        match framing {
            Framing::Length(total) => {
                let left = total.saturating_sub(self.read);
                if left == 0 {
                    return Ok(0);
                }
                let limit = out.len().min(left as usize);
                let n = self.raw(&mut out[..limit])?;
                if n == 0 {
                    return Err(HttpError::InvalidResponse);
                }
                self.read += n as u64;
                Ok(n)
            }
            Framing::Close => {
                let n = self.raw(out)?;
                self.read += n as u64;
                Ok(n)
            }
            Framing::Chunked {
                remaining,
                finished,
            } => {
                if *finished {
                    return Ok(0);
                }
                if *remaining == 0 {
                    let line = self.line()?;
                    let size_text = line.split(';').next().ok_or(HttpError::InvalidResponse)?;
                    let size = usize::from_str_radix(size_text.trim(), 16)
                        .map_err(|_| HttpError::InvalidResponse)?;
                    if size > 1 << 30 {
                        return Err(HttpError::BodyTooLarge);
                    }
                    if size == 0 {
                        let mut trailer_bytes = 0usize;
                        loop {
                            let trailer = self.line()?;
                            trailer_bytes = trailer_bytes
                                .checked_add(trailer.len() + 2)
                                .ok_or(HttpError::HeaderTooLarge)?;
                            if trailer_bytes > MAX_HEADER {
                                return Err(HttpError::HeaderTooLarge);
                            }
                            if trailer.is_empty() {
                                break;
                            }
                            let (name, value) =
                                trailer.split_once(':').ok_or(HttpError::InvalidResponse)?;
                            if !valid_header(name) || !valid_value(value) {
                                return Err(HttpError::InvalidResponse);
                            }
                        }
                        *finished = true;
                        return Ok(0);
                    }
                    *remaining = size
                }
                let limit = out.len().min(*remaining);
                let n = self.raw(&mut out[..limit])?;
                if n == 0 {
                    return Err(HttpError::InvalidResponse);
                }
                *remaining -= n;
                self.read += n as u64;
                if *remaining == 0 {
                    let mut end = [0; 2];
                    self.raw_exact(&mut end)?;
                    if end != *b"\r\n" {
                        return Err(HttpError::InvalidResponse);
                    }
                }
                Ok(n)
            }
        }
    }
    pub fn read_to_end(&mut self, limit: usize) -> Result<Vector<u8>, HttpError> {
        collect_response_body(limit, |out| self.read(out))
    }
}

fn collect_response_body(
    limit: usize,
    mut read: impl FnMut(&mut [u8]) -> Result<usize, HttpError>,
) -> Result<Vector<u8>, HttpError> {
    let mut out = Vector::new();
    let mut buffer = [0u8; 8192];
    loop {
        let n = read(&mut buffer)?;
        if n == 0 {
            break;
        }
        if out.len().checked_add(n).is_none_or(|v| v > limit) {
            return Err(HttpError::BodyTooLarge);
        }
        out.try_extend_from_slice(&buffer[..n])
            .map_err(|_| HttpError::Allocation)?
    }
    Ok(out)
}

pub struct Client {
    user_agent: Text,
}
impl Client {
    pub fn new() -> Self {
        Self {
            user_agent: "mrml/0.4".into(),
        }
    }
    pub fn user_agent(mut self, value: &str) -> Self {
        self.user_agent = value.into();
        self
    }
    pub fn get(&self, url: &str, headers: &[(&str, &str)]) -> Result<Response, HttpError> {
        let url = Url::parse(url)?;
        self.request(&url, "GET", headers, true, &[])
    }
    /// GET from one explicitly selected IP endpoint; no DNS or redirects.
    /// TLS still authenticates the URL's hostname and requires its usual trust checks.
    pub fn get_endpoint(
        &self,
        url: &str,
        endpoint: core::net::SocketAddr,
        headers: &[(&str, &str)],
    ) -> Result<Response, HttpError> {
        let url = Url::parse(url)?;
        if endpoint.port() != url.port {
            return Err(HttpError::InvalidUrl);
        }
        self.request_endpoint(&url, endpoint, "GET", headers, true, &[])
    }

    pub fn head(&self, url: &str, headers: &[(&str, &str)]) -> Result<Response, HttpError> {
        let url = Url::parse(url)?;
        self.request(&url, "HEAD", headers, true, &[])
    }
    pub fn post(
        &self,
        url: &str,
        headers: &[(&str, &str)],
        body: &[u8],
    ) -> Result<Response, HttpError> {
        if body.len() > 16 * 1024 * 1024 {
            return Err(HttpError::BodyTooLarge);
        }
        let url = Url::parse(url)?;
        self.request(&url, "POST", headers, true, body)
    }
    pub fn delete(&self, url: &str, headers: &[(&str, &str)]) -> Result<Response, HttpError> {
        let url = Url::parse(url)?;
        self.request(&url, "DELETE", headers, true, &[])
    }
    pub fn get_follow(
        &self,
        url: &str,
        headers: &[(&str, &str)],
        redirects: usize,
    ) -> Result<Response, HttpError> {
        self.get_follow_checked(url, headers, redirects, |_, _| true)
    }
    /// Resolve every redirect hop once and let the caller reject its exact endpoint before I/O.
    pub fn get_follow_checked<F>(
        &self,
        url: &str,
        headers: &[(&str, &str)],
        redirects: usize,
        mut allow_endpoint: F,
    ) -> Result<Response, HttpError>
    where
        F: FnMut(&Url, [u8; 4]) -> bool,
    {
        let mut current = Url::parse(url)?;
        let original_host = current.host.clone();
        let original_port = current.port;
        for _ in 0..=redirects {
            let address =
                mrml_runtime::TcpStream::resolve_host(&current.host).map_err(|_| HttpError::Tls)?;
            if !allow_endpoint(&current, address) {
                return Err(HttpError::InvalidUrl);
            }
            let same_origin = current.host == original_host && current.port == original_port;
            let response =
                self.request_resolved(&current, address, "GET", headers, same_origin, &[])?;
            if matches!(response.status, 301 | 302 | 303 | 307 | 308) {
                let location = Text::from(
                    response
                        .header("location")
                        .ok_or(HttpError::InvalidResponse)?,
                );
                current = current.resolve(&location)?;
                continue;
            }
            return Ok(response);
        }
        Err(HttpError::RedirectLimit)
    }
    fn request(
        &self,
        url: &Url,
        method: &str,
        headers: &[(&str, &str)],
        allow_sensitive: bool,
        body: &[u8],
    ) -> Result<Response, HttpError> {
        let address =
            mrml_runtime::TcpStream::resolve_host(&url.host).map_err(|_| HttpError::Tls)?;
        self.request_resolved(url, address, method, headers, allow_sensitive, body)
    }
    fn request_resolved(
        &self,
        url: &Url,
        address: [u8; 4],
        method: &str,
        headers: &[(&str, &str)],
        allow_sensitive: bool,
        body: &[u8],
    ) -> Result<Response, HttpError> {
        self.request_endpoint(url, core::net::SocketAddr::from((address, url.port)), method, headers, allow_sensitive, body)
    }

    fn request_endpoint(
        &self,
        url: &Url,
        endpoint: core::net::SocketAddr,
        method: &str,
        headers: &[(&str, &str)],
        allow_sensitive: bool,
        body: &[u8],
    ) -> Result<Response, HttpError> {
        if !valid_value(&self.user_agent) || self.user_agent.len() > 1024 {
            return Err(HttpError::InvalidUrl);
        }
        let stream = TlsClientStream::connect_endpoint(&url.host, endpoint, &[])
            .map_err(|_| HttpError::Tls)?;
        self.request_on_stream(url, stream, method, headers, allow_sensitive, body)
    }

    fn request_on_stream(
        &self,
        url: &Url,
        mut stream: TlsClientStream,
        method: &str,
        headers: &[(&str, &str)],
        allow_sensitive: bool,
        body: &[u8],
    ) -> Result<Response, HttpError> {
        if !valid_value(&self.user_agent) || self.user_agent.len() > 1024 {
            return Err(HttpError::InvalidUrl);
        }
        let mut request = mrml_runtime::mrml_format!(
            "{} {} HTTP/1.1\r\nHost: {}\r\nUser-Agent: {}\r\nConnection: close\r\n",
            method,
            url.target,
            url.authority(),
            self.user_agent
        );
        if !headers.iter().any(|(name, _)| name.eq_ignore_ascii_case("accept")) {
            request.push_str("Accept: */*\r\n");
        }
        for (name, value) in headers {
            if !allow_sensitive
                && (name.eq_ignore_ascii_case("authorization")
                    || name.eq_ignore_ascii_case("cookie")
                    || name.eq_ignore_ascii_case("proxy-authorization"))
            {
                continue;
            }
            if !valid_header(name) || !valid_value(value) {
                return Err(HttpError::InvalidUrl);
            }
            request.push_str(name);
            request.push_str(": ");
            request.push_str(value);
            request.push_str("\r\n")
        }
        if !body.is_empty() {
            request.push_str("Content-Length: ");
            request.push_str(&mrml_runtime::mrml_format!("{}", body.len()));
            request.push_str("\r\n");
        }
        request.push_str("\r\n");
        stream
            .write_all(request.as_bytes())
            .map_err(|_| HttpError::Tls)?;
        if !body.is_empty() {
            stream.write_all(body).map_err(|_| HttpError::Tls)?;
        }
        let mut received = Vector::new();
        let mut interim = 0;
        let (status, parsed, header_end) = loop {
            let header_end = loop {
                if let Some(end) = http1_head_end(&received)? {
                    break end;
                }
                let mut buffer = [0u8; 4096];
                let n = stream.read(&mut buffer).map_err(|_| HttpError::Tls)?;
                if n == 0 {
                    return Err(HttpError::InvalidResponse);
                }
                received
                    .try_extend_from_slice(&buffer[..n])
                    .map_err(|_| HttpError::Allocation)?
            };
            let (status, parsed) = parse_http1_head(&received[..header_end - 4])?;
            if final_response_status(status, false, &mut interim)? {
                break (status, parsed, header_end);
            }
            let remaining = received.len() - header_end;
            received.copy_within(header_end.., 0);
            received.truncate(remaining);
        };
        let mut transfer = None;
        for header in parsed.iter().filter(|h| h.name == "transfer-encoding") {
            if transfer.is_some() {
                return Err(HttpError::InvalidResponse);
            }
            transfer = Some(header.value.clone());
        }
        let mut content_length = None;
        for header in parsed.iter().filter(|h| h.name == "content-length") {
            let value: u64 = header
                .value
                .parse()
                .map_err(|_| HttpError::InvalidResponse)?;
            if content_length.is_some_and(|old| old != value) {
                return Err(HttpError::InvalidResponse);
            }
            content_length = Some(value)
        }
        let framing = if let Some(value) = transfer {
            if content_length.is_some() {
                return Err(HttpError::InvalidResponse);
            }
            if !value.eq_ignore_ascii_case("chunked") {
                return Err(HttpError::InvalidResponse);
            }
            Framing::Chunked {
                remaining: 0,
                finished: false,
            }
        } else if let Some(value) = content_length {
            Framing::Length(value)
        } else {
            Framing::Close
        };
        let mut pending = Vector::new();
        pending
            .try_extend_from_slice(&received[header_end..])
            .map_err(|_| HttpError::Allocation)?;
        Ok(Response {
            stream,
            pending,
            position: 0,
            status,
            headers: parsed,
            framing,
            read: 0,
        })
    }
}
impl Default for Client {
    fn default() -> Self {
        Self::new()
    }
}
fn http1_head_end(received: &[u8]) -> Result<Option<usize>, HttpError> {
    if let Some(position) = received.windows(4).position(|window| window == b"\r\n\r\n") {
        let end = position + 4;
        if end > MAX_HEADER {
            return Err(HttpError::HeaderTooLarge);
        }
        return Ok(Some(end));
    }
    if received.len() >= MAX_HEADER {
        return Err(HttpError::HeaderTooLarge);
    }
    Ok(None)
}

fn parse_http1_head(head: &[u8]) -> Result<(u16, Vector<Header>), HttpError> {
    let head = core::str::from_utf8(head).map_err(|_| HttpError::InvalidResponse)?;
    let mut lines = head.split("\r\n");
    let mut parts = lines
        .next()
        .ok_or(HttpError::InvalidResponse)?
        .splitn(3, ' ');
    if parts.next() != Some("HTTP/1.1") {
        return Err(HttpError::InvalidResponse);
    }
    let status = parts
        .next()
        .filter(|code| code.len() == 3 && code.bytes().all(|b| b.is_ascii_digit()))
        .ok_or(HttpError::InvalidResponse)?
        .parse()
        .map_err(|_| HttpError::InvalidResponse)?;
    let mut parsed = Vector::new();
    for line in lines {
        if line.starts_with([' ', '\t']) {
            return Err(HttpError::InvalidResponse);
        }
        let (name, value) = line.split_once(':').ok_or(HttpError::InvalidResponse)?;
        if !valid_header(name) || !valid_value(value) {
            return Err(HttpError::InvalidResponse);
        }
        parsed
            .try_push(Header {
                name: Text::from(name).to_ascii_lowercase(),
                value: value.trim().into(),
            })
            .map_err(|_| HttpError::Allocation)?;
    }
    Ok((status, parsed))
}

fn valid_header(value: &str) -> bool {
    !value.is_empty()
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-')
}
fn valid_value(value: &str) -> bool {
    value.bytes().all(|b| b == b'\t' || b >= 0x20 && b != 0x7f) && !value.contains(['\r', '\n'])
}
const MAX_TARGET: usize = 16 * 1024;

fn valid_target(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= MAX_TARGET
        && value.starts_with('/')
        && value.bytes().all(|b| b >= 0x21 && b <= 0x7e && b != b'\\')
}

#[cfg(test)]
mod tests {
    use super::*;
    struct HostileSource {
        remaining: u64,
        reported_after_read: u64,
        count: usize,
    }
    impl RequestBodySource for HostileSource {
        fn remaining(&self) -> u64 {
            self.remaining
        }
        fn read(&mut self, _: &mut [u8]) -> Result<usize, HttpError> {
            self.remaining = self.reported_after_read;
            Ok(self.count)
        }
    }
    #[test]
    fn streaming_request_sources_must_make_exact_bounded_progress() {
        let mut output = [0u8; 8];
        let mut exact = HostileSource {
            remaining: 8,
            reported_after_read: 4,
            count: 4,
        };
        assert_eq!(
            read_request_body_chunk(&mut exact, &mut output[..4], 8),
            Ok(4)
        );
        for mut hostile in [
            HostileSource {
                remaining: 8,
                reported_after_read: 8,
                count: 4,
            },
            HostileSource {
                remaining: 8,
                reported_after_read: 8,
                count: 0,
            },
            HostileSource {
                remaining: 8,
                reported_after_read: 0,
                count: 9,
            },
        ] {
            assert_eq!(
                read_request_body_chunk(&mut hostile, &mut output, 8),
                Err(HttpError::Io)
            );
        }
    }
    #[test]
    fn parses_and_resolves_https_urls() {
        let url = Url::parse("https://Example.COM:8443/a/b?q=1").unwrap();
        assert_eq!(url.host, "example.com");
        assert_eq!(url.port, 8443);
        assert_eq!(url.resolve("next").unwrap().target, "/a/next");
        assert_eq!(
            Url::parse("http://example.com"),
            Err(HttpError::UnsupportedScheme)
        );
        assert!(Url::parse("https://example.com/path%20ok").is_ok());
        assert!(Url::parse("https://example.com/a\r\nInjected: yes").is_err());
        assert!(Url::parse("https://bad_host.example/").is_err());
        assert!(Url::parse("https://-bad.example/").is_err());
    }
    #[test]
    fn response_body_at_the_exact_limit_still_checks_framed_completion() {
        for terminal in [Ok(0), Err(HttpError::InvalidResponse)] {
            let mut chunks = [b"abc".as_slice(), b"de".as_slice()].into_iter();
            let mut reads = 0;
            let result = collect_response_body(5, |output| {
                reads += 1;
                if let Some(bytes) = chunks.next() {
                    output[..bytes.len()].copy_from_slice(bytes);
                    Ok(bytes.len())
                } else {
                    terminal
                }
            });

            assert_eq!(reads, 3);
            match terminal {
                Ok(_) => assert_eq!(&result.unwrap()[..], b"abcde"),
                Err(error) => assert_eq!(result, Err(error)),
            }
        }
    }

    #[test]
    fn informational_heads_are_bounded_and_never_exposed_as_final() {
        let mut interim = 0;
        for _ in 0..MAX_INFORMATIONAL_RESPONSES {
            assert_eq!(final_response_status(103, false, &mut interim), Ok(false));
        }
        assert_eq!(final_response_status(200, true, &mut interim), Ok(true));
        assert_eq!(
            final_response_status(103, false, &mut interim),
            Err(HttpError::InvalidResponse)
        );
        assert_eq!(
            final_response_status(100, true, &mut 0),
            Err(HttpError::InvalidResponse)
        );
        assert_eq!(
            final_response_status(101, false, &mut 0),
            Err(HttpError::InvalidResponse)
        );
        assert_eq!(
            parse_http1_head(b"HTTP/1.1 103 Early Hints").unwrap().0,
            103
        );
    }

    #[test]
    fn relative_locations_preserve_an_explicit_empty_query() {
        let original = Url::parse("https://origin.example:8443/a/current?old=one").unwrap();
        let query_only = original.resolve("?#details").unwrap();
        let path_relative = query_only.resolve("next?").unwrap();
        let inherited = path_relative.resolve("#section").unwrap();
        let without_query = inherited.resolve("next").unwrap();

        for (resolved, target) in [
            (&query_only, "/a/current?"),
            (&path_relative, "/a/next?"),
            (&inherited, "/a/next?"),
            (&without_query, "/a/next"),
        ] {
            assert_eq!(resolved.host, original.host);
            assert_eq!(resolved.port, original.port);
            assert_eq!(resolved.authority(), "origin.example:8443");
            assert_eq!(resolved.target, target);
        }
        assert_eq!(original.target, "/a/current?old=one");
    }

    #[test]
    fn https_redirects_resolve_paths_queries_and_authorities() {
        let base = Url::parse("https://example.com:8443/a/b?q=old").unwrap();
        for (reference, expected) in [
            ("", "/a/b?q=old"),
            ("#section", "/a/b?q=old"),
            ("?q=next", "/a/b?q=next"),
            ("../item#detail", "/item"),
            ("./next/.", "/a/next/"),
            ("/one//two/../", "/one//"),
            ("/next?q=.././", "/next?q=.././"),
            ("/%2e%2e/next", "/%2e%2e/next"),
        ] {
            let resolved = base.resolve(reference).unwrap();
            assert_eq!(resolved.host, base.host);
            assert_eq!(resolved.port, base.port);
            assert_eq!(resolved.target, expected);
        }
        let next = base.resolve("//OTHER.example:9443/a/../new").unwrap();
        assert_eq!(next.host, "other.example");
        assert_eq!(next.port, 9443);
        assert_eq!(next.target, "/new");
        assert_eq!(
            base.resolve("HTTPS://other.example/a/../b").unwrap().target,
            "/b"
        );
        assert_eq!(
            base.resolve("http://other.example/"),
            Err(HttpError::UnsupportedScheme)
        );
        assert!(Url::parse("https://192.0.2.10/").is_err());
    }

    #[test]
    fn http1_redirect_head_preserves_relative_https_authority_at_the_header_limit() {
        let base = Url::parse("https://origin.example:8443/a/current").unwrap();
        let prefix = b"HTTP/1.1 307 Temporary Redirect\r\nLocation: ../next?q=two#section\r\nX-Note: ";
        let mut received = Vector::new();
        received.try_extend_from_slice(prefix).unwrap();
        while received.len() < MAX_HEADER - 4 {
            received.try_push(b'x').unwrap();
        }
        received.try_extend_from_slice(b"\r\n\r\nbody").unwrap();

        assert_eq!(http1_head_end(&received[..MAX_HEADER - 1]), Ok(None));
        let end = http1_head_end(&received).unwrap().unwrap();
        assert_eq!(end, MAX_HEADER);
        assert_eq!(&received[end..], b"body");
        let (status, headers) = parse_http1_head(&received[..end - 4]).unwrap();
        assert_eq!(status, 307);
        let location = headers.iter().find(|h| h.name == "location").unwrap();
        let destination = base.resolve(&location.value).unwrap();
        assert_eq!(destination.host, base.host);
        assert_eq!(destination.port, base.port);
        assert_eq!(destination.target, "/next?q=two");

        // One additional byte of ordinary header metadata exceeds the same limit.
        let mut oversized = Vector::new();
        oversized.try_extend_from_slice(prefix).unwrap();
        oversized.try_push(b'x').unwrap();
        oversized.try_extend_from_slice(&received[prefix.len()..]).unwrap();
        assert_eq!(http1_head_end(&oversized[..MAX_HEADER]), Err(HttpError::HeaderTooLarge));
        assert_eq!(http1_head_end(&oversized), Err(HttpError::HeaderTooLarge));
    }

    #[test]
    fn http1_redirect_head_rejects_unsupported_authority_forms_on_resolution() {
        let base = Url::parse("https://origin.example:8443/current").unwrap();
        for (head, expected) in [
            (
                &b"HTTP/1.1 302 Found\r\nLocation: http://other.example/next\r\n\r\n"[..],
                HttpError::UnsupportedScheme,
            ),
            (
                &b"HTTP/1.1 302 Found\r\nLocation: //[2001:db8::10]:8443/next\r\n\r\n"[..],
                HttpError::InvalidUrl,
            ),
        ] {
            let end = http1_head_end(head).unwrap().unwrap();
            let (status, headers) = parse_http1_head(&head[..end - 4]).unwrap();
            assert_eq!(status, 302);
            let location = headers.iter().find(|h| h.name == "location").unwrap();
            assert_eq!(base.resolve(&location.value), Err(expected));
        }
    }

    #[test]
    fn checked_follow_rejects_a_resolved_endpoint_before_connecting() {
        let mut observed = None;
        let result =
            Client::new().get_follow_checked("https://localhost/", &[], 0, |url, address| {
                observed = Some((url.host.clone(), address));
                false
            });
        assert!(matches!(result, Err(HttpError::InvalidUrl)));
        let (host, address) = observed.unwrap();
        assert_eq!(host, "localhost");
        assert_eq!(address[0], 127);
    }
    #[test]
    fn live_get_when_configured() {
        let Some(url) = mrml_runtime::environment_variable("MRML_HTTP_LIVE_URL") else {
            return;
        };
        let mut response = Client::new().get_follow(&url, &[], 5).unwrap();
        assert_eq!(response.status, 200);
        assert!(!response.read_to_end(2 * 1024 * 1024).unwrap().is_empty());
    }
    #[test]
    fn live_bounded_range_when_configured() {
        let Some(url) = mrml_runtime::environment_variable("MRML_HTTP_RANGE_URL") else {
            return;
        };
        let mut response = Client::new()
            .get_follow(&url, &[("Range", "bytes=0-1023")], 8)
            .unwrap();
        assert_eq!(response.status, 206);
        assert!(
            response
                .header("content-range")
                .is_some_and(|value| value.starts_with("bytes 0-1023/"))
        );
        assert_eq!(response.read_to_end(2048).unwrap().len(), 1024);
    }
}

#[cfg(test)]
mod ipv6_tests;

/// Offline HTTPS/SVCB wire decoder for the later Happy Eyeballs resolver.
pub mod service_binding;

/// Explicit TLS-authenticated DNS resolver for the Happy Eyeballs work.
pub mod dns;
