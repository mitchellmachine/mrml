//! Direct HTTPS connection selection from IETF Happy Eyeballs v3 draft-06.
//! See sections 4–7 and 9. A DNS result is only a candidate for the caller's route.

use crate::address_selection::DestinationPreference;
pub use crate::direct_socket::{DirectSocketProvider, DirectSocketPurpose};
use crate::direct_socket::SocketRoute;
pub use crate::address_selection::{
    PathTransport, SelectedSource, SelectedSourceIdentity, SourceDeprecation,
};
#[path = "address_row_mapping.rs"]
pub mod address_row_mapping;
#[path = "direct_network_snapshot.rs"]
mod direct_network_snapshot;
pub use direct_network_snapshot::{
    DirectNetworkChanges, DirectNetworkOwner, DirectNetworkSnapshot, ObservedDirectNetwork,
    SourceDeprecationObservation,
};
use crate::dns::{
    DiscoveryAnswer, DiscoveryError, DnsDiscovery, DnsDiscoveryPoll, DnsError, DnsName,
    DnsObservation, DnsQuestion, DnsRecord, DnsReply, EncryptedResolver, RecordType,
    answer_https_target, sample_record_index,
    start_bounded_discovery,
};
use crate::service_binding::{
    ALPN, ECH, HttpsAlpnSupport, HttpsServiceProtocolError, IPV4_HINT, IPV6_HINT,
    NO_DEFAULT_ALPN, PORT, ServiceBinding,
};
use crate::{
    Client, Http2ClientConnection, Http2Response, Http3ClientConnection, Http3Response, HttpError,
    QuicVersion, Response, Url, valid_header, valid_value,
};
use core::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use core::time::Duration;
use mrml_runtime::{
    IoBudget, JoinHandle, OrderedMap, Receiver, Sender, Shared, Text, Vector, blocking_channel,
    sleep_millis, spawn_joinable,
};
use mrml_tls::{QuicAlpn, TlsClientStream};

const RESOLUTION_DELAY: Duration = Duration::from_millis(25);
const PREF64_TIMEOUT: Duration = Duration::from_secs(1);
const ATTEMPT_DELAY: Duration = Duration::from_millis(250);
const MIN_ATTEMPT_DELAY: Duration = Duration::from_millis(10);
const TLS_PROGRESS_DELAY: Duration = Duration::from_millis(250);
const MAX_ATTEMPTS: usize = 32;
const MAX_EXAMINED_CANDIDATES: usize = 128;
const MAX_ACTIVE: usize = 4;
const MAX_SERVICES: usize = 8;
const MAX_TARGETS: usize = MAX_SERVICES + 2;
const MAX_ADDRESSES: usize = 32;
const MAX_BUDGET: Duration = Duration::from_secs(30);
const MAX_CALLER_HEADER_FIELDS: usize = 252;
// Use one conservative size bound that fits the HTTP/2 encoder's single
// HEADERS frame as well as the HTTP/1.1 and HTTP/3 serializers.
const MAX_REQUEST_HEAD_BYTES: usize = 16 * 1024;

/// An already authorized direct network selection. These callbacks do not
/// create endpoint rights. Bind the answer to one network configuration.
pub trait DirectRoutePolicy {
    fn network_is_current(&mut self) -> bool;
    fn permits_endpoint(
        &mut self,
        origin: &Url,
        endpoint: SocketAddr,
        transport: DirectTransport,
    ) -> bool;

    /// Which family discovery should wait for during the resolution delay.
    fn prefer_ipv6(&self) -> bool;

    /// Copy an already selected source from this network's route snapshot.
    /// The endpoint is the unsynthesized destination used for ordering.
    /// Return None if the source is unknown or the snapshot has no such input.
    /// Use unknown deprecation or omit the path type when the current owner
    /// has no observation of that attribute.
    fn selected_source(
        &self,
        _endpoint: SocketAddr,
        _transport: DirectTransport,
    ) -> Option<SelectedSource> {
        None
    }

    fn ipv4_route_available(&self, address: Ipv4Addr) -> bool;

    /// The selected network's already discovered RFC 6052 prefix.
    fn nat64_prefix(&self) -> Option<Nat64Prefix>;

    /// Opt in to RFC 7050 on an IPv6-only network without a known prefix.
    fn discover_nat64(&self) -> bool {
        false
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum HappyEyeballsError {
    Http(HttpError),
    Deadline,
    NetworkChanged,
    Discovery,
    UnsupportedService,
    ServiceUnavailable,
    NoUsableIpv4Route,
    NoConnection,
    Worker,
    Limit,
}

impl From<HttpError> for HappyEyeballsError {
    fn from(error: HttpError) -> Self {
        Self::Http(error)
    }
}

impl core::fmt::Display for HappyEyeballsError {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Http(error) => error.fmt(formatter),
            Self::Deadline => {
                formatter.write_str("direct HTTPS connection budget expired or invalid")
            }
            Self::NetworkChanged => formatter.write_str("selected network has changed"),
            Self::Discovery => formatter.write_str("protected DNS discovery failed"),
            Self::UnsupportedService => {
                formatter.write_str("HTTPS service requires an unavailable protocol or parameter")
            }
            Self::ServiceUnavailable => formatter.write_str("HTTPS service is unavailable"),
            Self::NoUsableIpv4Route => {
                formatter.write_str("IPv4 destination has no admitted route or NAT64 prefix")
            }
            Self::NoConnection => formatter.write_str("no admitted HTTPS endpoint authenticated"),
            Self::Worker => formatter.write_str("connection worker could not start or retire"),
            Self::Limit => formatter.write_str("HTTPS discovery or connection limit exceeded"),
        }
    }
}

impl core::error::Error for HappyEyeballsError {}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DirectTransport {
    Tcp,
    Quic,
}

/// An RFC 6052 prefix supplied by the current route owner.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Nat64Prefix {
    network: [u8; 16],
    length: u8,
}

const WELL_KNOWN_PREFIX: Nat64Prefix = Nat64Prefix {
    network: [0, 0x64, 0xff, 0x9b, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
    length: 96,
};

impl Nat64Prefix {
    pub fn new(network: Ipv6Addr, length: u8) -> Option<Self> {
        let bytes = network.octets();
        (matches!(length, 32 | 40 | 48 | 56 | 64 | 96)
            && bytes[usize::from(length / 8)..]
                .iter()
                .all(|byte| *byte == 0)
            && bytes[8] == 0
            && !network.is_multicast()
            && network.to_ipv4_mapped().is_none())
        .then_some(Self {
            network: bytes,
            length,
        })
    }

    pub fn synthesize(&self, ip: Ipv4Addr) -> Ipv6Addr {
        let mut bytes = self.network;
        for (index, part) in ip.octets().into_iter().enumerate() {
            bytes[self.index(index)] = part;
        }
        Ipv6Addr::from(bytes)
    }

    pub fn extract(&self, ip: Ipv6Addr) -> Option<Ipv4Addr> {
        let bytes = ip.octets();
        let ipv4 = Ipv4Addr::from(core::array::from_fn::<_, 4, _>(|index| {
            bytes[self.index(index)]
        }));
        // This also checks the reserved octet and suffix.
        (self.synthesize(ipv4) == ip).then_some(ipv4)
    }

    fn from_resolver_answers(answers: impl Iterator<Item = Ipv6Addr> + Clone) -> Option<Self> {
        let first = Ipv4Addr::new(192, 0, 0, 170);
        let second = Ipv4Addr::new(192, 0, 0, 171);
        for address in answers.clone() {
            for length in [96, 64, 56, 48, 40, 32] {
                let mut network = address.octets();
                network[usize::from(length / 8)..].fill(0);
                let Some(prefix) = Self::new(network.into(), length) else {
                    continue;
                };
                if prefix.extract(address) == Some(first)
                    && answers
                        .clone()
                        .any(|other| prefix.extract(other) == Some(second))
                {
                    return Some(prefix);
                }
            }
        }
        None
    }

    fn index(&self, ipv4_octet: usize) -> usize {
        let start = usize::from(self.length / 8);
        let offset = start + ipv4_octet;
        offset + usize::from(start <= 8 && offset >= 8)
    }
}

/// DNS input that supplied the winning candidate's address.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DirectAddressSource {
    /// A or AAAA answer for the chosen target.
    AddressRecord,
    /// An address hint in an HTTPS ServiceMode record.
    HttpsHint,
}

/// Scheduling reason for a direct HTTPS connection attempt that actually started.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DirectAttemptReason {
    /// The first admitted attempt in this request.
    Initial,
    /// The applicable pacing timer elapsed while a candidate could still start.
    TimedFallback,
    /// The most recently started attempt failed and opened pacing immediately.
    CurrentAttemptFailure,
}

/// Value-only summary of opt-in direct HTTPS establishment.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct DirectAttemptReport {
    /// Reason for the last admitted start, which may differ from the winner.
    pub last_started: Option<DirectAttemptReason>,
    /// Establishment returned an elapsed request deadline after accepting the budget.
    pub deadline_exhausted: bool,
}

/// Winning HTTP response. HTTP/1.1 streams its body. HTTP/2 and HTTP/3 use
/// their already bounded buffered response paths.
pub enum DirectResponse {
    Http1(Response),
    Http2(Http2Response),
    Http3(Http3Response),
}

enum Connection {
    Http1(TlsClientStream),
    Http2(Http2ClientConnection),
    Http3(Http3ClientConnection),
}

impl Connection {
    fn establish(
        origin: &str,
        candidate: Candidate,
        budget: IoBudget,
        tcp_connected: impl FnOnce(),
        sockets: &SocketRoute,
    ) -> Result<Self, HttpError> {
        match candidate.transport {
            DirectTransport::Tcp => {
                let tls = sockets
                    .tls(
                        DirectSocketPurpose::Destination,
                        origin,
                        candidate.endpoint,
                        &["h2", "http/1.1"],
                        budget,
                        tcp_connected,
                    )
                    .map_err(|_| HttpError::Tls)?;
                match tls.negotiated_protocol() {
                    Some("h2") => Http2ClientConnection::from_bounded_tls(tls).map(Self::Http2),
                    Some("http/1.1") => Ok(Self::Http1(tls)),
                    None if !candidate.require_alpn => Ok(Self::Http1(tls)),
                    _ => Err(HttpError::TlsHandshake),
                }
            }
            DirectTransport::Quic => {
                let quic = sockets
                    .quic(
                        DirectSocketPurpose::Destination,
                        origin,
                        candidate.endpoint,
                        QuicVersion::V1,
                        QuicAlpn::Http3,
                        budget,
                    )
                    .map_err(|_| HttpError::Tls)?;
                Http3ClientConnection::from_authenticated_quic(quic).map(Self::Http3)
            }
        }
    }

    fn finish_bounded_io(&mut self) -> Result<(), HttpError> {
        match self {
            Self::Http1(tls) => tls.finish_bounded_io().map_err(|_| HttpError::TlsTransport),
            Self::Http2(h2) => h2.finish_bounded_io(),
            Self::Http3(h3) => h3.finish_bounded_io(),
        }
    }
}

// The race owns scheduling and cancellation. The I/O implementation supplies
// only discovery, establishment and application dispatch for that race.
trait RaceIo: Clone + Send + 'static {
    type Established: Send;
    type Response;

    fn discover(
        &self,
        origin: &Url,
        budget: IoBudget,
        sockets: &SocketRoute,
    ) -> Result<DnsDiscovery, DiscoveryError>;

    fn query(
        &self,
        question: &DnsQuestion,
        budget: IoBudget,
        sockets: &SocketRoute,
    ) -> Result<DnsReply, DnsError>;

    fn establish(
        &self,
        origin: &str,
        candidate: Candidate,
        budget: IoBudget,
        tcp_connected: impl FnOnce(),
        sockets: &SocketRoute,
    ) -> Result<Self::Established, HttpError>;

    fn detach(&self, connection: &mut Self::Established) -> Result<(), HttpError>;

    fn dispatch_get(
        &self,
        client: &Client,
        origin: &Url,
        headers: &[(&str, &str)],
        connection: Self::Established,
    ) -> Result<Self::Response, HttpError>;
}

impl RaceIo for Shared<EncryptedResolver> {
    type Established = Connection;
    type Response = DirectResponse;

    fn discover(
        &self,
        origin: &Url,
        budget: IoBudget,
        sockets: &SocketRoute,
    ) -> Result<DnsDiscovery, DiscoveryError> {
        start_bounded_discovery(origin, self.clone(), budget, sockets.clone())
    }

    fn query(
        &self,
        question: &DnsQuestion,
        budget: IoBudget,
        sockets: &SocketRoute,
    ) -> Result<DnsReply, DnsError> {
        self.query_bounded(question, budget, sockets)
    }

    fn establish(
        &self,
        origin: &str,
        candidate: Candidate,
        budget: IoBudget,
        tcp_connected: impl FnOnce(),
        sockets: &SocketRoute,
    ) -> Result<Connection, HttpError> {
        Connection::establish(origin, candidate, budget, tcp_connected, sockets)
    }

    fn detach(&self, connection: &mut Connection) -> Result<(), HttpError> {
        connection.finish_bounded_io()
    }

    fn dispatch_get(
        &self,
        client: &Client,
        origin: &Url,
        headers: &[(&str, &str)],
        connection: Connection,
    ) -> Result<DirectResponse, HttpError> {
        match connection {
            Connection::Http1(tls) => client
                .request_on_stream(origin, tls, "GET", headers, true, &[])
                .map(DirectResponse::Http1),
            Connection::Http2(mut h2) => h2
                .request("GET", &origin.authority(), &origin.target, headers)
                .map(DirectResponse::Http2),
            Connection::Http3(mut h3) => h3
                .request("GET", &origin.authority(), &origin.target, headers)
                .map(DirectResponse::Http3),
        }
    }
}

impl Client {
    /// Explicit direct HTTPS GET using one configured encrypted resolver and route.
    /// The budget covers discovery and establishment. Application I/O uses
    /// the selected HTTP transport's existing timeout and body behavior.
    /// No redirects, cleartext, alternate resolver, or scoped-route fallback.
    /// URL fragments stay local. The path and query form the request target.
    /// Caller header names must be lowercase. Field values cannot begin or end
    /// with ASCII space or tab. This method owns the authority, connection
    /// controls, and framing of its bodyless GET.
    pub fn get_happy_eyeballs(
        &self,
        url: &str,
        headers: &[(&str, &str)],
        resolver: Shared<EncryptedResolver>,
        route: &mut impl DirectRoutePolicy,
        timeout: Duration,
    ) -> Result<DirectResponse, HappyEyeballsError> {
        self.get_happy_eyeballs_with_address_source(url, headers, resolver, route, timeout)
            .map(|(response, _)| response)
    }

    /// Run the same explicit GET and return the winning address's DNS input.
    /// This observation carries no destination identity or route authority.
    pub fn get_happy_eyeballs_with_address_source(
        &self,
        url: &str,
        headers: &[(&str, &str)],
        resolver: Shared<EncryptedResolver>,
        route: &mut impl DirectRoutePolicy,
        timeout: Duration,
    ) -> Result<(DirectResponse, DirectAddressSource), HappyEyeballsError> {
        self.get_happy_eyeballs_via(url, headers, resolver, route, timeout, SocketRoute::Runtime)
    }

    /// Run the same explicit GET and return a redacted attempt report on either outcome.
    /// The report contains no endpoints, timing values, or authority. An invalid
    /// timeout leaves the report empty even though the operation returns a deadline error.
    pub fn get_happy_eyeballs_with_attempt_report(
        &self,
        url: &str,
        headers: &[(&str, &str)],
        resolver: Shared<EncryptedResolver>,
        route: &mut impl DirectRoutePolicy,
        timeout: Duration,
    ) -> (
        Result<(DirectResponse, DirectAddressSource), HappyEyeballsError>,
        DirectAttemptReport,
    ) {
        let mut report = DirectAttemptReport::default();
        let outcome = self.get_happy_eyeballs_with_report_io(
            url,
            headers,
            resolver,
            route,
            timeout,
            SocketRoute::Runtime,
            &mut report,
        );
        (outcome, report)
    }

    pub(crate) fn get_happy_eyeballs_via(
        &self,
        url: &str,
        headers: &[(&str, &str)],
        resolver: Shared<EncryptedResolver>,
        route: &mut impl DirectRoutePolicy,
        timeout: Duration,
        sockets: SocketRoute,
    ) -> Result<(DirectResponse, DirectAddressSource), HappyEyeballsError> {
        self.get_happy_eyeballs_with_io(url, headers, resolver, route, timeout, sockets)
    }

    fn get_happy_eyeballs_with_io<I: RaceIo>(
        &self,
        url: &str,
        headers: &[(&str, &str)],
        io: I,
        route: &mut impl DirectRoutePolicy,
        timeout: Duration,
        sockets: SocketRoute,
    ) -> Result<(I::Response, DirectAddressSource), HappyEyeballsError> {
        self.get_happy_eyeballs_with_report_io(
            url,
            headers,
            io,
            route,
            timeout,
            sockets,
            &mut DirectAttemptReport::default(),
        )
    }

    fn get_happy_eyeballs_with_report_io<I: RaceIo>(
        &self,
        url: &str,
        headers: &[(&str, &str)],
        io: I,
        route: &mut impl DirectRoutePolicy,
        timeout: Duration,
        sockets: SocketRoute,
        report: &mut DirectAttemptReport,
    ) -> Result<(I::Response, DirectAddressSource), HappyEyeballsError> {
        let request_url = url.split_once('#').map_or(url, |(prefix, _)| prefix);
        let origin = Url::parse(request_url)?;
        validate_request_head(&origin, &self.user_agent, headers)?;
        if timeout.is_zero() || timeout > MAX_BUDGET {
            return Err(HappyEyeballsError::Deadline);
        }
        let outcome = (|| {
            let budget = IoBudget::new(timeout);
            let result = connect(&origin, &io, route, budget.clone(), &sockets, report);
            if matches!(&sockets, SocketRoute::Owner(_))
                && (!route.network_is_current() || !sockets.is_current())
            {
                return Err(HappyEyeballsError::NetworkChanged);
            }
            let (winner, connection) = result?;
            dispatch_after_route_check(
                || {
                    route.network_is_current()
                        && route.permits_endpoint(&origin, winner.endpoint, winner.transport)
                        && route.network_is_current()
                        && sockets.is_current()
                },
                || budget.elapsed(),
                budget.duration(),
                || {
                    io.dispatch_get(self, &origin, headers, connection)
                        .map(|response| (response, winner.address_source))
                        .map_err(Into::into)
                },
            )
        })();
        report.deadline_exhausted = matches!(outcome, Err(HappyEyeballsError::Deadline));
        outcome
    }
}

fn dispatch_after_route_check<T>(
    route_accepts_winner: impl FnOnce() -> bool,
    elapsed: impl FnOnce() -> Duration,
    timeout: Duration,
    dispatch: impl FnOnce() -> Result<T, HappyEyeballsError>,
) -> Result<T, HappyEyeballsError> {
    if !route_accepts_winner() {
        return Err(HappyEyeballsError::NetworkChanged);
    }
    // Cleanup cancels the workers' shared signal. Elapsed time still
    // measures the original deadline, including the final route check.
    finish_establishment(elapsed(), timeout, Ok(()))?;
    dispatch()
}

// The operation budget still applies when the final observation is made,
// including after workers have drained and policy callbacks have completed.
fn finish_establishment<T>(
    elapsed: Duration,
    timeout: Duration,
    outcome: Result<T, HappyEyeballsError>,
) -> Result<T, HappyEyeballsError> {
    if elapsed >= timeout {
        return Err(HappyEyeballsError::Deadline);
    }
    outcome
}

fn validate_request_head(
    origin: &Url,
    user_agent: &str,
    headers: &[(&str, &str)],
) -> Result<(), HttpError> {
    if headers.len() > MAX_CALLER_HEADER_FIELDS
        || !valid_direct_field_value(user_agent)
        || user_agent.len() > 1024
    {
        return Err(HttpError::InvalidUrl);
    }
    // This allowance covers all generated parts of any one request head,
    // including the field names, framing, and the default Accept field.
    let mut bytes = 256 + origin.authority().len() + origin.target.len() + user_agent.len();
    for &(name, value) in headers {
        if !valid_header(name)
            || name.bytes().any(|byte| byte.is_ascii_uppercase())
            || !valid_direct_field_value(value)
            || matches!(
                name,
                "host"
                    | "content-length"
                    | "transfer-encoding"
                    | "connection"
                    | "proxy-connection"
                    | "keep-alive"
                    | "upgrade"
                    | "http2-settings"
                    | "te"
                    | "trailer"
                    | "expect"
                    | "proxy-authorization"
            )
        {
            return Err(HttpError::InvalidUrl);
        }
        // 32 bytes per field upper-bounds overhead in all three encoders.
        bytes = bytes
            .checked_add(32)
            .and_then(|size| size.checked_add(name.len()))
            .and_then(|size| size.checked_add(value.len()))
            .ok_or(HttpError::InvalidUrl)?;
    }
    if bytes > MAX_REQUEST_HEAD_BYTES {
        return Err(HttpError::InvalidUrl);
    }
    Ok(())
}

fn valid_direct_field_value(value: &str) -> bool {
    valid_value(value) && value == value.trim_matches([' ', '\t'])
}

type AddressLists = [Vector<IpAddr>; 2];

fn empty_addresses() -> AddressLists {
    [Vector::new(), Vector::new()]
}

struct AddressAnswer {
    addresses: Vector<IpAddr>,
    expires: Option<Duration>,
}

struct Target {
    name: DnsName,
    answers: [Option<AddressAnswer>; 2],
    answered: [bool; 2],
    first_reply_at: [Option<Duration>; 2],
}

struct Service {
    target: usize,
    priority: u32,
    port: u16,
    require_alpn: bool,
    hints: AddressLists,
    tcp: bool,
    quic: bool,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct Candidate {
    service: usize,
    endpoint: SocketAddr,
    transport: DirectTransport,
    require_alpn: bool,
    address_expires: Option<Duration>,
    address_source: DirectAddressSource,
}

impl Candidate {
    fn address_is_current(self, now: Duration) -> bool {
        self.address_expires.is_none_or(|expiry| now < expiry)
    }
}

struct Plan {
    targets: Vector<Target>,
    services: Vector<Service>,
    first_address: Option<Duration>,
    https: bool,
    https_expires: Option<Duration>,
    https_received_at: Option<Duration>,
    primary_family: usize,
    nat64: Option<Nat64Prefix>,
    examined: Vector<Candidate>,
    attempts_started: usize,
    last_started_family: [Option<usize>; MAX_SERVICES + 2],
}

fn without_https(priority: u32, port: u16, target: usize) -> Service {
    Service {
        target,
        priority,
        port,
        require_alpn: false,
        hints: empty_addresses(),
        tcp: true,
        quic: false,
    }
}

fn shuffle_equal_priority(
    services: &mut [Service],
    mut choose: impl FnMut(usize) -> Result<usize, DnsError>,
) -> Result<(), HappyEyeballsError> {
    for index in 0..services.len() {
        let priority = services[index].priority;
        let remaining = || {
            (index..services.len()).filter(|&other| services[other].priority == priority)
        };
        let count = remaining().count();
        if count > 1 {
            let draw = choose(count).map_err(|_| HappyEyeballsError::Discovery)?;
            let selected = remaining().nth(draw).ok_or(HappyEyeballsError::Discovery)?;
            services.swap(index, selected);
        }
    }
    Ok(())
}

impl Plan {
    fn new(
        origin: DnsName,
        prefer_ipv6: bool,
        nat64: Option<Nat64Prefix>,
    ) -> Result<Self, HappyEyeballsError> {
        let mut plan = Self {
            targets: Vector::new(),
            services: Vector::new(),
            first_address: None,
            https: false,
            https_expires: None,
            https_received_at: None,
            primary_family: usize::from(!prefer_ipv6),
            nat64,
            examined: Vector::new(),
            attempts_started: 0,
            last_started_family: [None; MAX_SERVICES + 2],
        };
        plan.target(origin)?;
        Ok(plan)
    }

    fn target(&mut self, name: DnsName) -> Result<usize, HappyEyeballsError> {
        if let Some(index) = self.targets.iter().position(|target| target.name == name) {
            return Ok(index);
        }
        if self.targets.len() >= MAX_TARGETS {
            return Err(HappyEyeballsError::Limit);
        }
        let index = self.targets.len();
        self.targets
            .try_push(Target {
                name,
                answers: [None, None],
                answered: [false, false],
                first_reply_at: [None, None],
            })
            .map_err(|_| HappyEyeballsError::Limit)?;
        Ok(index)
    }

    fn addresses(
        &mut self,
        target: usize,
        kind: RecordType,
        result: Result<DnsReply, DnsError>,
        now: Duration,
    ) -> Result<(), HappyEyeballsError> {
        let family = usize::from(kind == RecordType::A);
        self.targets[target].answered[family] = true;
        let Ok(reply) = result else { return Ok(()) };
        let received = reply.discovery_received_at().unwrap_or(now);
        let first = &mut self.targets[target].first_reply_at[family];
        *first = Some(first.map_or(received, |earlier| earlier.min(received)));
        let mut addresses = Vector::new();
        let expires = reply.discovery_expires_at();
        for record in reply.records() {
            match record {
                DnsRecord::A(ip) => push_address(&mut addresses, ip.into())?,
                DnsRecord::Aaaa(ip) => push_address(&mut addresses, self.normalize(ip))?,
                DnsRecord::Https(_) => return Err(HappyEyeballsError::Discovery),
            }
        }
        if !addresses.is_empty() && expires.is_none_or(|expiry| now < expiry) {
            self.note_address_receipt(&reply, now);
        }
        self.targets[target].answers[family] = Some(AddressAnswer { addresses, expires });
        Ok(())
    }

    fn note_address_receipt(&mut self, reply: &DnsReply, now: Duration) {
        let received = reply.discovery_received_at().unwrap_or(now);
        // Independent resolver queues may be drained out of receipt order.
        self.first_address = Some(self.first_address.map_or(received, |first| first.min(received)));
    }

    fn set_nat64(&mut self, prefix: Option<Nat64Prefix>) {
        let Some(prefix) = prefix else { return };
        self.nat64 = Some(prefix);
        let normalize = |addresses: &mut Vector<IpAddr>| {
            for address in addresses.iter_mut() {
                if let IpAddr::V6(ip) = address
                    && let Some(extracted) = prefix.extract(*ip)
                {
                    *address = IpAddr::V4(extracted);
                }
            }
        };
        for target in &mut self.targets {
            for answer in target.answers.iter_mut().flatten() {
                normalize(&mut answer.addresses);
            }
        }
        for service in &mut self.services {
            for addresses in &mut service.hints {
                normalize(addresses);
            }
        }
    }

    fn normalize(&self, address: Ipv6Addr) -> IpAddr {
        self.nat64
            .and_then(|prefix| prefix.extract(address))
            .map_or(IpAddr::V6(address), IpAddr::V4)
    }

    fn https_answer(
        &mut self,
        origin: &Url,
        lookup: &DnsQuestion,
        final_question: &DnsQuestion,
        reply: &DnsReply,
        now: Duration,
        choose_equal_priority: impl FnMut(usize) -> Result<usize, DnsError>,
    ) -> Result<(), HappyEyeballsError> {
        let expires_at = reply.discovery_expires_at();
        if expires_at.is_some_and(|expiry| now >= expiry) {
            return Err(HappyEyeballsError::NoConnection);
        }
        let direct_reply = final_question.name() == lookup.name()
            && reply.canonical_name() == lookup.name();
        let at_prefixed_origin = origin.port != 443 && direct_reply;
        let mut fallback_blocked = false;
        for record in reply.records() {
            let DnsRecord::Https(binding) = record else {
                return Err(HappyEyeballsError::Discovery);
            };
            if binding.parameter(ECH).is_some() {
                return Err(HappyEyeballsError::UnsupportedService);
            }
            let protocols = match binding.https_protocols(
                origin.port,
                HttpsAlpnSupport {
                    http1: true,
                    http2: true,
                    http3: true,
                },
                &[ALPN, NO_DEFAULT_ALPN, PORT, IPV4_HINT, IPV6_HINT],
            ) {
                Ok(protocols) => protocols,
                Err(error) => {
                    // A direct reply can describe distinct alternatives that
                    // only lack a shared ALPN. Keep the authority fallback in
                    // that case and preserve refusal for other failures.
                    fallback_blocked |= error != HttpsServiceProtocolError::NoSupportedTransport
                        || !direct_reply
                        || binding.target_is_root()
                        || !answer_https_target(binding)
                            .is_ok_and(|target| target != self.targets[0].name);
                    continue;
                }
            };
            if self.services.len() >= MAX_SERVICES {
                return Err(HappyEyeballsError::Limit);
            }
            let target = if binding.target_is_root() {
                if at_prefixed_origin {
                    // The HTTPS lookup uses a port prefix. The implicit
                    // ServiceMode target reuses the origin's address queries.
                    0
                } else {
                    self.target(reply.canonical_name().clone())?
                }
            } else {
                self.target(
                    answer_https_target(binding).map_err(|_| HappyEyeballsError::Discovery)?,
                )?
            };
            let hints = self.address_hints(binding)?;

            self.services
                .try_push(Service {
                    target,
                    priority: u32::from(binding.priority()),
                    port: protocols.port(),
                    require_alpn: binding.parameter(NO_DEFAULT_ALPN).is_some(),
                    hints,
                    tcp: protocols.tcp_alpn().next().is_some(),
                    quic: protocols.quic_alpn().next().is_some(),
                })
                .map_err(|_| HappyEyeballsError::Limit)?;
        }
        if self.services.is_empty() {
            if fallback_blocked {
                return Err(HappyEyeballsError::UnsupportedService);
            }
            if reply.is_nxdomain() && origin.port == 443 && final_question.name() == lookup.name() {
                return Err(HappyEyeballsError::ServiceUnavailable);
            }
        }
        // Shuffle only the services published at each equal priority. The
        // address groups for each service move together before racing starts.
        shuffle_equal_priority(&mut self.services, choose_equal_priority)?;
        if final_question.name() != lookup.name() {
            let target = self.target(reply.canonical_name().clone())?;
            self.services
                .try_push(without_https(u32::MAX - 1, origin.port, target))
                .map_err(|_| HappyEyeballsError::Limit)?;
        }
        self.services
            .try_push(without_https(u32::MAX, origin.port, 0))
            .map_err(|_| HappyEyeballsError::Limit)?;
        self.https = true;
        self.https_expires = expires_at;
        self.https_received_at = Some(reply.discovery_received_at().unwrap_or(now));
        Ok(())
    }

    fn expired_address_query(
        &self,
        now: Duration,
        refreshed: [bool; 2],
    ) -> Option<(usize, DnsQuestion)> {
        if !self.https_current(now) || self.search_limit_reached() {
            return None;
        }
        let (service, family) = self
            .services
            .iter()
            .filter_map(|service| {
                let target = &self.targets[service.target];
                [self.primary_family, 1 - self.primary_family]
                    .into_iter()
                    .find(|&family| {
                        !refreshed[family]
                            && target.answers[family].as_ref().is_some_and(|answer| {
                                !answer.addresses.is_empty()
                                    && answer.expires.is_some_and(|expiry| now >= expiry)
                            })
                    })
                    .map(|family| (service, family))
            })
            .min_by_key(|(service, _)| service.priority)?;
        let name = self.targets[service.target].name.clone();
        let kind = if family == 0 {
            RecordType::Aaaa
        } else {
            RecordType::A
        };
        Some((service.target, DnsQuestion::at_name(name, kind)))
    }

    fn https_current(&self, now: Duration) -> bool {
        self.https && !self.https_expired(now)
    }

    fn https_expired(&self, now: Duration) -> bool {
        self.https_expires.is_some_and(|expiry| now >= expiry)
    }

    fn search_limit_reached(&self) -> bool {
        self.examined.len() >= MAX_EXAMINED_CANDIDATES || self.attempts_started >= MAX_ATTEMPTS
    }

    fn examine(&mut self, candidate: Candidate) -> Result<(), HappyEyeballsError> {
        self.examined
            .try_push(candidate)
            .map_err(|_| HappyEyeballsError::Limit)
    }

    fn record_start(&mut self, candidate: Candidate, family: usize) {
        self.attempts_started += 1;
        self.last_started_family[candidate.service] = Some(family);
    }

    fn check_search_limit(&self, active: usize) -> Result<(), HappyEyeballsError> {
        if active == 0 && self.search_limit_reached() {
            return Err(HappyEyeballsError::Limit);
        }
        Ok(())
    }

    fn next(
        &self,
        now: Duration,
        selected_source: impl Fn(Candidate) -> Option<SelectedSource>,
        ready: impl Fn(IpAddr) -> bool,
    ) -> Option<Candidate> {
        if !self.https_current(now) || self.search_limit_reached() {
            return None;
        }
        // A hint can start the resolution window only if its family's reply
        // was still outstanding when the HTTPS record arrived. Compare receipt
        // times because resolver queues need not be drained in arrival order.
        let first_hint = self.https_received_at.filter(|&received| {
            self.services.iter().any(|service| {
                let target = &self.targets[service.target];
                service.hints.iter().enumerate().any(|(family, hints)| {
                    !hints.is_empty()
                        && target.first_reply_at[family].is_none_or(|reply| received < reply)
                })
            })
        });
        let delay_elapsed = self
            .first_address
            .into_iter()
            .chain(first_hint)
            .min()
            .is_some_and(|first| now.saturating_sub(first) >= RESOLUTION_DELAY);
        // Give a higher-priority service its share of the initial resolution
        // window. Once it has started an attempt, ordinary fallback applies.
        let resolving_priority = if delay_elapsed {
            None
        } else {
            self.services
                .iter()
                .enumerate()
                .filter(|(index, service)| {
                    self.last_started_family[*index].is_none()
                        && self.targets[service.target].answered.contains(&false)
                })
                .map(|(_, service)| service.priority)
                .min()
        };
        self.services
            .iter()
            .enumerate()
            .filter(|(_, service)| resolving_priority.is_none_or(|priority| service.priority <= priority))
            .filter_map(|(index, service)| {
                let target = &self.targets[service.target];
                let addresses = |family: usize| match &target.answers[family] {
                    Some(answer) if answer.expires.is_some_and(|expiry| now >= expiry) => &[][..],
                    Some(answer) => &answer.addresses[..],
                    None => &service.hints[family][..],
                };
                if !target.answered[self.primary_family]
                    && addresses(self.primary_family).is_empty()
                    && !delay_elapsed
                {
                    return None;
                }

                let mut best_default = [None; 2];
                // Index by whether to use deprecation, then path type, then
                // address family. Keep one order for the entire service group
                // and compare each optional attribute only if it is known for
                // every eligible candidate.
                let mut best_with_source = [[[None; 2]; 2]; 2];
                let mut sources_complete = true;
                let mut deprecation_complete = true;
                let mut deprecation_by_source = OrderedMap::new();
                let mut paths_complete = true;
                let address_options = (0..2).flat_map(|family| {
                    let answer = target.answers[family].as_ref();
                    let expiry = answer.and_then(|answer| answer.expires);
                    let source = if answer.is_some() {
                        DirectAddressSource::AddressRecord
                    } else {
                        DirectAddressSource::HttpsHint
                    };
                    addresses(family)
                        .iter()
                        .copied()
                        .map(move |ip| (ip, expiry, source))
                });
                for (ip, address_expires, address_source) in address_options {
                    if !ready(ip) {
                        continue;
                    }
                    let endpoint = SocketAddr::new(ip, service.port);
                    let family = usize::from(ip.is_ipv4());
                    for transport in [
                        service.quic.then_some(DirectTransport::Quic),
                        service.tcp.then_some(DirectTransport::Tcp),
                    ]
                    .into_iter()
                    .flatten()
                    {
                        if self.examined.iter().any(|attempt| {
                            attempt.endpoint == endpoint && attempt.transport == transport
                        }) {
                            continue;
                        }
                        let candidate = Candidate {
                            service: index,
                            endpoint,
                            transport,
                            require_alpn: service.require_alpn,
                            address_expires,
                            address_source,
                        };
                        let source =
                            selected_source(candidate).and_then(|source| source.for_family(ip));
                        sources_complete &= source.is_some();
                        // Deprecation describes the address row, even when
                        // several destinations share that row. If the owner
                        // reports a conflict, skip this rule for the group.
                        deprecation_complete = deprecation_complete
                            && source.is_some_and(|source| {
                                let status = source.deprecation();
                                status != SourceDeprecation::Unknown
                                    && source.identity().is_none_or(|row| {
                                        deprecation_by_source
                                            .try_insert(row, status)
                                            .is_ok_and(|previous| {
                                                previous.is_none_or(|previous| previous == status)
                                            })
                                    })
                            });
                        paths_complete &= source.is_some_and(SelectedSource::has_path_transport);
                        let observed = DestinationPreference::of(ip, source);
                        prefer(
                            &mut best_default[family],
                            candidate,
                            DestinationPreference::of(ip, None),
                        );
                        for (use_deprecation, by_path) in best_with_source.iter_mut().enumerate() {
                            for (use_path, by_family) in by_path.iter_mut().enumerate() {
                                prefer(
                                    &mut by_family[family],
                                    candidate,
                                    observed.with_observed_fields(
                                        use_deprecation != 0,
                                        use_path != 0,
                                    ),
                                );
                            }
                        }
                    }
                }
                let best = if sources_complete {
                    best_with_source[usize::from(deprecation_complete)][usize::from(paths_complete)]
                } else {
                    best_default
                };
                let first = self.last_started_family[index].map_or_else(
                    || match best {
                        [Some((_, ipv6)), Some((_, ipv4))]
                            if ipv4.for_family_comparison() > ipv6.for_family_comparison() =>
                        {
                            1
                        }
                        _ => 0,
                    },
                    |last| 1 - last,
                );
                best[first]
                    .or(best[1 - first])
                    .map(|(candidate, _)| (service.priority, candidate))
            })
            .min_by_key(|(priority, _)| *priority)
            .map(|(_, candidate)| candidate)
    }
}

fn prefer(
    current: &mut Option<(Candidate, DestinationPreference)>,
    candidate: Candidate,
    preference: DestinationPreference,
) {
    if current.is_none_or(|(_, previous)| preference > previous) {
        *current = Some((candidate, preference));
    }
}

fn dial_endpoint(
    endpoint: SocketAddr,
    ipv4_route: bool,
    prefix: Option<Nat64Prefix>,
) -> Option<SocketAddr> {
    match endpoint.ip() {
        IpAddr::V4(ip) if !ipv4_route => prefix
            .filter(|prefix| {
                synthesis_candidate(ip)
                    && (*prefix != WELL_KNOWN_PREFIX || well_known_prefix_destination(ip))
            })
            .map(|prefix| SocketAddr::new(prefix.synthesize(ip).into(), endpoint.port())),
        IpAddr::V6(ip)
            if WELL_KNOWN_PREFIX
                .extract(ip)
                .is_some_and(|ipv4| !well_known_prefix_destination(ipv4)) =>
        {
            None
        }
        _ => Some(endpoint),
    }
}

fn well_known_prefix_destination(ip: Ipv4Addr) -> bool {
    // RFC 6052 section 3.1. Use the globally reachable IPv4 unicast
    // classification from the IANA special-purpose registry (2026-12-08).
    match ip.octets() {
        [192, 0, 0, 9 | 10] => true,
        [0 | 10 | 127 | 224..=255, ..]
        | [100, 64..=127, ..]
        | [169, 254, ..]
        | [172, 16..=31, ..]
        | [192, 0, 0 | 2, _]
        | [192, 88, 99, _]
        | [192, 168, ..]
        | [198, 18 | 19, ..]
        | [198, 51, 100, _]
        | [203, 0, 113, _] => false,
        _ => true,
    }
}

fn needs_pref64(ip: IpAddr, ipv4_route_available: impl FnOnce(Ipv4Addr) -> bool) -> bool {
    match ip {
        IpAddr::V4(ip) => synthesis_candidate(ip) && !ipv4_route_available(ip),
        IpAddr::V6(_) => false,
    }
}

fn synthesis_candidate(ip: Ipv4Addr) -> bool {
    ip.octets()[0] != 0 && !ip.is_loopback() && !ip.is_link_local()
}

// A completed answer is usable only if the worker obtained it before the
// independent probe cutoff. A delayed observation does not extend the probe.
fn prefix_result(
    deadline: Duration,
    now: Duration,
    completed: Option<(Duration, Option<Nat64Prefix>)>,
) -> Option<Option<Nat64Prefix>> {
    if let Some((received, prefix)) = completed {
        return Some(if received < deadline { prefix } else { None });
    }
    (now >= deadline).then_some(None)
}

fn push_address(addresses: &mut Vector<IpAddr>, address: IpAddr) -> Result<(), HappyEyeballsError> {
    if address.is_unspecified()
        || address.is_multicast()
        || matches!(address, IpAddr::V4(ip) if ip.is_broadcast())
        || matches!(address, IpAddr::V6(ip) if ip.to_ipv4_mapped().is_some())
        || addresses.contains(&address)
    {
        return Ok(());
    }
    if addresses.len() >= MAX_ADDRESSES {
        return Err(HappyEyeballsError::Limit);
    }
    addresses
        .try_push(address)
        .map_err(|_| HappyEyeballsError::Limit)
}

impl Plan {
    fn address_hints(
        &self,
        binding: ServiceBinding<'_>,
    ) -> Result<AddressLists, HappyEyeballsError> {
        let mut hints = empty_addresses();
        for bytes in binding
            .parameter(IPV6_HINT)
            .unwrap_or_default()
            .chunks_exact(16)
        {
            let octets: [u8; 16] = bytes
                .try_into()
                .map_err(|_| HappyEyeballsError::Discovery)?;
            push_address(&mut hints[0], self.normalize(Ipv6Addr::from(octets)))?;
        }
        for bytes in binding
            .parameter(IPV4_HINT)
            .unwrap_or_default()
            .chunks_exact(4)
        {
            let octets: [u8; 4] = bytes
                .try_into()
                .map_err(|_| HappyEyeballsError::Discovery)?;
            push_address(&mut hints[1], Ipv4Addr::from(octets).into())?;
        }
        Ok(hints)
    }
}

#[derive(Default)]
struct Pacing {
    newest: Option<(usize, Duration)>,
    immediate: bool,
    tls_until: Duration,
}

impl Pacing {
    fn start_reason(&self, now: Duration) -> Option<DirectAttemptReason> {
        let Some((_, started)) = self.newest else {
            return Some(DirectAttemptReason::Initial);
        };
        if self.immediate {
            return Some(DirectAttemptReason::CurrentAttemptFailure);
        }
        let deadline = started
            .saturating_add(ATTEMPT_DELAY.max(MIN_ATTEMPT_DELAY))
            .max(self.tls_until);
        (now >= deadline).then_some(DirectAttemptReason::TimedFallback)
    }

    #[cfg(test)]
    fn allows_start(&self, now: Duration) -> bool {
        self.start_reason(now).is_some()
    }

    fn started(&mut self, serial: usize, now: Duration) {
        self.newest = Some((serial, now));
        self.immediate = false;
        self.tls_until = Duration::ZERO;
    }

    fn tcp_connected(&mut self, serial: usize, now: Duration, attempt_deadline: Duration) {
        if self.newest.is_some_and(|(latest, _)| latest == serial) {
            self.tls_until = now.saturating_add(TLS_PROGRESS_DELAY).min(attempt_deadline);
        }
    }

    fn failed(&mut self, serial: usize) {
        if self.newest.is_some_and(|(latest, _)| latest == serial) {
            self.immediate = true;
        }
    }
}

enum AttemptEvent<T> {
    TcpConnected {
        serial: usize,
        when: Duration,
        attempt_deadline: Duration,
    },
    Finished(usize, Candidate, Result<T, HttpError>),
}

type AddressReply = (usize, RecordType, Result<DnsReply, DnsError>);

struct Workers {
    budget: IoBudget,
    jobs: [Option<(usize, JoinHandle)>; MAX_ACTIVE],
    address_jobs: Vector<JoinHandle>,
    active: usize,
}

impl Workers {
    fn join_attempt(&mut self, serial: usize) -> Result<(), HappyEyeballsError> {
        let slot = self
            .jobs
            .iter_mut()
            .find(|slot| slot.as_ref().is_some_and(|(id, _)| *id == serial))
            .ok_or(HappyEyeballsError::Worker)?;
        let (_, worker) = slot.take().ok_or(HappyEyeballsError::Worker)?;
        self.active -= 1;
        if worker.join() {
            Ok(())
        } else {
            Err(HappyEyeballsError::Worker)
        }
    }

    fn start_address_query<I: RaceIo>(
        &mut self,
        io: &I,
        sockets: &SocketRoute,
        target: usize,
        question: DnsQuestion,
        output: &Sender<AddressReply>,
    ) -> Result<(), HappyEyeballsError> {
        let io = io.clone();
        let sockets = sockets.clone();
        let budget = self.budget.capped(Duration::from_secs(3));
        let output = output.clone();
        let worker = spawn_joinable(move || {
            let family = question.record_type();
            let answer = io.query(&question, budget.clone(), &sockets).map(|mut reply| {
                reply.stamp_discovery_receipt(budget.elapsed());
                reply
            });
            let _ = output.try_send((target, family, answer));
        })
        .map_err(|_| HappyEyeballsError::Worker)?;
        self.address_jobs.push(worker);
        Ok(())
    }

    fn retire_after_winner<T>(
        &mut self,
        discovery: &mut DnsDiscovery,
        attempt_tx: Sender<AttemptEvent<T>>,
        attempts: Receiver<AttemptEvent<T>>,
    ) -> Result<(), HappyEyeballsError> {
        discovery.request_stop();
        let race_drained = self.drain();
        let discovery_drained = discovery.stop_and_join();
        // Keep the receiver alive until all senders have finished. This
        // discards completed losers without processing them as candidates.
        drop(attempt_tx);
        drop(attempts);
        race_drained?;
        discovery_drained.map_err(|_| HappyEyeballsError::Worker)
    }

    fn drain(&mut self) -> Result<(), HappyEyeballsError> {
        self.budget.cancel();
        let mut clean = true;
        for slot in &mut self.jobs {
            if let Some((_, worker)) = slot.take() {
                clean &= worker.join();
            }
        }
        while let Some(worker) = self.address_jobs.pop() {
            clean &= worker.join();
        }
        if clean {
            Ok(())
        } else {
            Err(HappyEyeballsError::Worker)
        }
    }
}

impl Drop for Workers {
    fn drop(&mut self) {
        let _ = self.drain();
    }
}

fn connect<I: RaceIo, R: DirectRoutePolicy>(
    origin: &Url,
    io: &I,
    route: &mut R,
    budget: IoBudget,
    sockets: &SocketRoute,
    report: &mut DirectAttemptReport,
) -> Result<(Candidate, I::Established), HappyEyeballsError> {
    if !route.network_is_current() || !sockets.is_current() {
        return Err(HappyEyeballsError::NetworkChanged);
    }
    let mut plan = Plan::new(
        DnsName::parse(&origin.host).map_err(|_| HappyEyeballsError::Discovery)?,
        route.prefer_ipv6(),
        route.nat64_prefix(),
    )?;
    let https_lookup =
        DnsQuestion::for_https_origin(origin).map_err(|_| HappyEyeballsError::Discovery)?;
    let mut discovery = io
        .discover(origin, budget.clone(), sockets)
        .map_err(|_| HappyEyeballsError::Discovery)?;
    let timeout = budget.duration();
    // Two initial lookups per alternate target and at most two refreshes
    // fit here. The origin's initial lookups use the discovery channel.
    let (answer_tx, answers) = blocking_channel::<AddressReply>(2 * MAX_TARGETS);
    let (attempt_tx, attempts) = blocking_channel::<AttemptEvent<I::Established>>(2 * MAX_ACTIVE);
    let mut workers = Workers {
        budget: budget.clone(),
        jobs: [const { None }; MAX_ACTIVE],
        address_jobs: Vector::with_capacity(2 * MAX_TARGETS + 1)
            .map_err(|_| HappyEyeballsError::Limit)?,
        active: 0,
    };
    let (prefix_tx, prefix_rx) = blocking_channel(1);
    let mut prefix_deadline = None;
    if plan.nat64.is_none() && route.discover_nat64() {
        let io = io.clone();
        let sockets = sockets.clone();
        let budget = budget.capped(PREF64_TIMEOUT);
        prefix_deadline = Some(budget.duration());
        let worker = spawn_joinable(move || {
            let prefix = DnsQuestion::new("ipv4only.arpa", RecordType::Aaaa)
                .ok()
                .and_then(|question| io.query(&question, budget.clone(), &sockets).ok())
                .and_then(|reply| {
                    let mut addresses = [None; MAX_ADDRESSES];
                    for (slot, record) in addresses.iter_mut().zip(reply.records()) {
                        if let DnsRecord::Aaaa(address) = record {
                            *slot = Some(address);
                        }
                    }
                    Nat64Prefix::from_resolver_answers(addresses.into_iter().flatten())
                });
            let _ = prefix_tx.try_send((budget.elapsed(), prefix));
        })
        .map_err(|_| HappyEyeballsError::Worker)?;
        workers.address_jobs.push(worker);
    }
    let mut pacing = Pacing::default();
    let mut discovery_done = false;
    let mut queued_discovery = None;
    let mut queued_address = None;
    let mut address_pending = 0;
    let mut refreshed_addresses = [false; 2];
    let mut no_ipv4_route = false;
    'race: loop {
        if budget.remaining_millis().is_none() {
            return Err(HappyEyeballsError::Deadline);
        }
        if !route.network_is_current() || !sockets.is_current() {
            return Err(HappyEyeballsError::NetworkChanged);
        }
        let now = budget.elapsed();
        while !discovery_done {
            let observation = match queued_discovery.take() {
                Some(answer) => DnsDiscoveryPoll::Answer(answer),
                None => discovery.poll_answer().map_err(|_| HappyEyeballsError::Discovery)?,
            };
            match observation {
                DnsDiscoveryPoll::Finished => discovery_done = true,
                DnsDiscoveryPoll::Pending => break,
                DnsDiscoveryPoll::Answer(DnsObservation { question, answer }) => {
                    let record_type = question.record_type();
                    match answer {
                        Ok(DiscoveryAnswer::Reply(reply)) if record_type == RecordType::Https => {
                            plan.https_answer(
                                origin,
                                &https_lookup,
                                &question,
                                &reply,
                                now,
                                sample_record_index,
                            )?;
                            for index in 1..plan.targets.len() {
                                for family in [RecordType::Aaaa, RecordType::A] {
                                    let question = DnsQuestion::at_name(
                                        plan.targets[index].name.clone(),
                                        family,
                                    );
                                    workers.start_address_query(io, sockets, index, question, &answer_tx)?;
                                    address_pending += 1;
                                }
                            }
                        }
                        Ok(DiscoveryAnswer::Reply(reply)) => {
                            plan.addresses(0, record_type, Ok(reply), now)?
                        }
                        Ok(DiscoveryAnswer::ServiceUnavailable) => {
                            return Err(HappyEyeballsError::ServiceUnavailable);
                        }
                        Err(_) if record_type == RecordType::Https => {
                            return Err(HappyEyeballsError::Discovery);
                        }
                        Err(error) => plan.addresses(0, record_type, Err(error), now)?,
                    }
                }
            }
        }
        while let Some((index, family, answer)) =
            queued_address.take().or_else(|| answers.try_recv().ok())
        {
            plan.addresses(index, family, answer, now)?;
            address_pending -= 1;
        }
        while let Ok(event) = attempts.try_recv() {
            let (serial, candidate, result) = match event {
                AttemptEvent::TcpConnected { serial, when, attempt_deadline } => {
                    pacing.tcp_connected(serial, when, attempt_deadline);
                    continue;
                }
                AttemptEvent::Finished(serial, candidate, result) => (serial, candidate, result),
            };
            workers.join_attempt(serial)?;
            if let Ok(mut stream) = result {
                if budget.remaining_millis().is_none() {
                    return Err(HappyEyeballsError::Deadline);
                }
                if !route.network_is_current() {
                    return Err(HappyEyeballsError::NetworkChanged);
                }
                if route.permits_endpoint(origin, candidate.endpoint, candidate.transport)
                    && io.detach(&mut stream).is_ok()
                {
                    // Detach the authenticated winner before fencing all remaining I/O.
                    workers.retire_after_winner(&mut discovery, attempt_tx, attempts)?;
                    if !route.network_is_current() {
                        return Err(HappyEyeballsError::NetworkChanged);
                    }
                    return finish_establishment(
                        budget.elapsed(),
                        timeout,
                        Ok((candidate, stream)),
                    );
                }
            }
            pacing.failed(serial);
        }
        let now = budget.elapsed();
        if workers.active != 0 && now < timeout
            && let Some((target, question)) = plan.expired_address_query(now, refreshed_addresses)
        {
            // Spend the family's refresh slot at admission, even if the
            // lookup is slow or fails. Use the current service and resolver.
            let family = usize::from(question.record_type() == RecordType::A);
            workers.start_address_query(io, sockets, target, question, &answer_tx)?;
            refreshed_addresses[family] = true;
            address_pending += 1;
        }
        if let Some(deadline) = prefix_deadline
            && let Some(prefix) = prefix_result(deadline, now, prefix_rx.try_recv().ok())
        {
            plan.set_nat64(prefix);
            prefix_deadline = None;
        }
        let next_ready = |plan: &Plan, route: &R| {
            plan.next(
                now,
                |candidate| route.selected_source(candidate.endpoint, candidate.transport),
                |ip| {
                    prefix_deadline.is_none()
                        || !needs_pref64(ip, |ip| route.ipv4_route_available(ip))
                },
            )
        };
        let mut next = next_ready(&plan, route);
        if let Some(reason) = pacing.start_reason(now).filter(|_| workers.active < MAX_ACTIVE) {
            while let Some(mut candidate) = next {
                let logical_candidate = candidate;
                let logical_family = usize::from(candidate.endpoint.is_ipv4());
                let ipv4_route = match candidate.endpoint.ip() {
                    IpAddr::V4(ip) => route.ipv4_route_available(ip),
                    IpAddr::V6(_) => true,
                };
                let Some(endpoint) = dial_endpoint(candidate.endpoint, ipv4_route, plan.nat64)
                else {
                    no_ipv4_route = true;
                    plan.examine(logical_candidate)?;
                    next = next_ready(&plan, route);
                    continue;
                };
                candidate.endpoint = endpoint;
                let permitted =
                    route.permits_endpoint(origin, candidate.endpoint, candidate.transport);
                if !route.network_is_current() {
                    return Err(HappyEyeballsError::NetworkChanged);
                }
                if !permitted {
                    plan.examine(logical_candidate)?;
                    next = next_ready(&plan, route);
                    continue;
                }
                // Address answers may arrive while route policy is running.
                // Re-rank before committing this candidate to the attempt list.
                if !discovery_done {
                    match discovery.poll_answer().map_err(|_| HappyEyeballsError::Discovery)? {
                        DnsDiscoveryPoll::Answer(answer) => {
                            queued_discovery = Some(answer);
                            continue 'race;
                        }
                        DnsDiscoveryPoll::Finished => discovery_done = true,
                        DnsDiscoveryPoll::Pending => {}
                    }
                }
                if let Ok(answer) = answers.try_recv() {
                    queued_address = Some(answer);
                    continue 'race;
                }

                // Policy callbacks may take time after the candidate was
                // selected. Let already-started attempts continue on expiry.
                let started_at = budget.elapsed();
                if started_at >= budget.duration() {
                    return Err(HappyEyeballsError::Deadline);
                }
                if !plan.https_current(started_at) {
                    break;
                }
                if !candidate.address_is_current(started_at) {
                    continue 'race;
                }
                plan.examine(logical_candidate)?;
                let serial = plan.attempts_started;
                let tx = attempt_tx.clone();
                let host =
                    Text::try_from_str(&origin.host).map_err(|_| HappyEyeballsError::Limit)?;
                let budget = budget.capped(Duration::from_secs(3));
                let slot = workers
                    .jobs
                    .iter_mut()
                    .find(|slot| slot.is_none())
                    .ok_or(HappyEyeballsError::Worker)?;
                let sockets = sockets.clone();
                let io = io.clone();
                let worker = spawn_joinable(move || {
                    let tcp_connected = || {
                        let _ = tx.try_send(AttemptEvent::TcpConnected {
                            serial,
                            when: budget.elapsed(),
                            attempt_deadline: budget.duration(),
                        });
                    };
                    let result =
                        io.establish(&host, candidate, budget.clone(), tcp_connected, &sockets);
                    let _ = tx.try_send(AttemptEvent::Finished(serial, candidate, result));
                })
                .map_err(|_| HappyEyeballsError::Worker)?;
                *slot = Some((serial, worker));
                workers.active += 1;
                plan.record_start(candidate, logical_family);
                pacing.started(serial, started_at);
                report.last_started = Some(reason);
                break;
            }
        }
        // Active attempts can still authenticate after either limit is
        // reached. Process their completion before reporting exhaustion.
        plan.check_search_limit(workers.active)?;
        // Only an already-started attempt can succeed after HTTPS expiry.
        // With no attempts left, the pending DNS work cannot create a winner.
        if workers.active == 0
            && (plan.https_expired(budget.elapsed())
                || (next.is_none()
                    && discovery_done
                    && address_pending == 0
                    && !(prefix_deadline.is_some()
                        && plan.next(now, |_| None, |ip| {
                            needs_pref64(ip, |ip| route.ipv4_route_available(ip))
                        }).is_some())))
        {
            let exhausted = if no_ipv4_route {
                HappyEyeballsError::NoUsableIpv4Route
            } else {
                HappyEyeballsError::NoConnection
            };
            return finish_establishment(budget.elapsed(), timeout, Err(exhausted));
        }
        sleep_millis(2);
    }
}

#[cfg(test)]
mod tests {
    mod client_integration {
        use super::*;
        use crate::dns::reply_from_answers;
        use core::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

        const APPLICATION_HEADERS: &[(&str, &str)] = &[("x-label", "two words"), ("x-empty", "")];

        #[derive(Clone, Copy)]
        enum Scenario {
            Ready,
            ProtectedError,
            Ech,
        }

        #[derive(Default)]
        struct Events {
            discoveries: AtomicUsize,
            empty_answers: AtomicUsize,
            aaaa_pending: AtomicBool,
            aaaa_joined: AtomicBool,
            attempts: AtomicUsize,
            dispatches: AtomicUsize,
            dispatched_target: Option<mrml_runtime::OnceCell<Text>>,
            expected_user_agent: Option<&'static str>,
        }

        #[derive(Clone)]
        struct InMemoryIo {
            scenario: Scenario,
            events: Shared<Events>,
        }

        struct Established {
            endpoint: SocketAddr,
            detached: bool,
        }

        struct FixtureRoute;

        impl DirectRoutePolicy for FixtureRoute {
            fn network_is_current(&mut self) -> bool {
                true
            }

            fn permits_endpoint(&mut self, _: &Url, _: SocketAddr, _: DirectTransport) -> bool {
                true
            }

            fn prefer_ipv6(&self) -> bool {
                false
            }

            fn ipv4_route_available(&self, _: Ipv4Addr) -> bool {
                true
            }

            fn nat64_prefix(&self) -> Option<Nat64Prefix> {
                None
            }
        }

        impl RaceIo for InMemoryIo {
            type Established = Established;
            type Response = (SocketAddr, Text);

            fn discover(
                &self,
                origin: &Url,
                budget: IoBudget,
                sockets: &SocketRoute,
            ) -> Result<DnsDiscovery, DiscoveryError> {
                self.events.discoveries.fetch_add(1, Ordering::Relaxed);
                let io = self.clone();
                let sockets = sockets.clone();
                DnsDiscovery::start_for_test(origin, budget.clone(), move |question| {
                    io.query(question, budget.clone(), &sockets)
                })
            }

            fn query(
                &self,
                question: &DnsQuestion,
                budget: IoBudget,
                _: &SocketRoute,
            ) -> Result<DnsReply, DnsError> {
                let kind = question.record_type();
                if kind == RecordType::Https {
                    return match self.scenario {
                        Scenario::Ready => Ok(reply_from_answers(
                            question,
                            &[
                                b"\0\x01\x05empty\x07example\0",
                                b"\0\x02\x05ready\x07example\0\0\x03\0\x02\x24\xe3",
                            ],
                        )),
                        Scenario::ProtectedError => Err(DnsError::Transport(HttpError::Io)),
                        Scenario::Ech => {
                            Ok(reply_from_answers(question, &[b"\0\x01\0\0\x05\0\x01\x01"]))
                        }
                    };
                }
                if question.name() == &DnsName::parse("empty.example").unwrap() {
                    let reply = reply_from_answers(question, &[]);
                    self.events.empty_answers.fetch_add(1, Ordering::Release);
                    return Ok(reply);
                }
                if question.name() == &DnsName::parse("ready.example").unwrap() && kind == RecordType::A {
                    while self.events.empty_answers.load(Ordering::Acquire) != 2 {
                        if budget.remaining_millis().is_none() {
                            return Err(DnsError::DiscoveryCancelled);
                        }
                        sleep_millis(1);
                    }
                    return Ok(reply_from_answers(question, &[&[192, 0, 2, 42]]));
                }
                if question.name() == &DnsName::parse("origin.example").unwrap() {
                    if kind == RecordType::A && !matches!(self.scenario, Scenario::Ready) {
                        // An otherwise usable origin address must not relax either refusal.
                        return Ok(reply_from_answers(question, &[&[192, 0, 2, 10]]));
                    }
                    if kind == RecordType::Aaaa && matches!(self.scenario, Scenario::Ready) {
                        self.events.aaaa_pending.store(true, Ordering::Release);
                        // Wait cooperatively on the exact race budget, with the original
                        // deadline bounding the wait even if the test regresses.
                        while budget.remaining_millis().is_some() {
                            sleep_millis(1);
                        }
                        assert!(budget.elapsed() < budget.duration());
                        let ip: Ipv6Addr = "2001:db8::41".parse().unwrap();
                        let reply = reply_from_answers(question, &[&ip.octets()]);
                        self.events.aaaa_joined.store(true, Ordering::Release);
                        return Ok(reply);
                    }
                }
                Ok(reply_from_answers(question, &[]))
            }

            fn establish(
                &self,
                origin: &str,
                candidate: Candidate,
                budget: IoBudget,
                tcp_connected: impl FnOnce(),
                _: &SocketRoute,
            ) -> Result<Established, HttpError> {
                self.events.attempts.fetch_add(1, Ordering::Relaxed);
                assert_eq!(origin, "origin.example");
                assert_eq!(candidate.transport, DirectTransport::Tcp);
                assert_eq!(candidate.endpoint, SocketAddr::from(([192, 0, 2, 42], 9443)));
                while !self.events.aaaa_pending.load(Ordering::Acquire) {
                    if budget.remaining_millis().is_none() {
                        return Err(HttpError::Io);
                    }
                    sleep_millis(1);
                }
                tcp_connected();
                Ok(Established { endpoint: candidate.endpoint, detached: false })
            }

            fn detach(&self, connection: &mut Established) -> Result<(), HttpError> {
                assert!(!self.events.aaaa_joined.load(Ordering::Acquire));
                connection.detached = true;
                Ok(())
            }

            fn dispatch_get(
                &self,
                client: &Client,
                origin: &Url,
                headers: &[(&str, &str)],
                connection: Established,
            ) -> Result<Self::Response, HttpError> {
                if let Some(expected) = self.events.expected_user_agent {
                    assert_eq!(client.user_agent.as_str(), expected);
                }
                if self.events.expected_user_agent.is_some() || !headers.is_empty() {
                    assert_eq!(headers, APPLICATION_HEADERS);
                }
                assert!(connection.detached);
                assert!(self.events.aaaa_joined.load(Ordering::Acquire));
                self.events.dispatches.fetch_add(1, Ordering::Relaxed);
                if let Some(target) = &self.events.dispatched_target {
                    target.set(origin.target.clone()).unwrap();
                }
                Ok((connection.endpoint, origin.authority()))
            }
        }

        fn run(scenario: Scenario, events: Shared<Events>) -> Result<
            ((SocketAddr, Text), DirectAddressSource),
            HappyEyeballsError,
        > {
            Client::new().get_happy_eyeballs_with_io(
                "https://origin.example:8443/",
                &[],
                InMemoryIo { scenario, events },
                &mut FixtureRoute,
                Duration::from_secs(10),
                SocketRoute::Runtime,
            )
        }

        #[test]
        fn opt_in_client_keeps_fragment_local_and_dispatches_the_original_query() {
            for (url, target) in [
                ("https://Origin.Example:8443#details", "/"),
                (
                    "https://Origin.Example:8443?tag=a%23b#details",
                    "/?tag=a%23b",
                ),
                (
                    "https://Origin.Example:8443/guide?q=a%23b#details",
                    "/guide?q=a%23b",
                ),
            ] {
                let events = Shared::new(Events {
                    dispatched_target: Some(mrml_runtime::OnceCell::new()),
                    ..Events::default()
                });
                let ((endpoint, authority), source) = Client::new()
                    .get_happy_eyeballs_with_io(
                        url,
                        &[],
                        InMemoryIo {
                            scenario: Scenario::Ready,
                            events: events.clone(),
                        },
                        &mut FixtureRoute,
                        Duration::from_secs(10),
                        SocketRoute::Runtime,
                    )
                    .unwrap();
                assert_eq!(endpoint, SocketAddr::from(([192, 0, 2, 42], 9443)));
                assert_eq!(authority, Text::from("origin.example:8443"));
                assert_eq!(source, DirectAddressSource::AddressRecord);
                assert_eq!(
                    events.dispatched_target.as_ref().unwrap().get(),
                    Some(&Text::from(target))
                );
                assert_eq!(events.dispatches.load(Ordering::Relaxed), 1);
            }
        }

        #[test]
        fn public_opt_in_fragment_input_still_checks_the_deadline_and_authority() {
            use crate::dns::{DOQ_DEFAULT_PORT, DoqResolver};

            let endpoint = SocketAddr::from(([192, 0, 2, 53], DOQ_DEFAULT_PORT));
            let resolver = Shared::new(EncryptedResolver::Quic(
                DoqResolver::new("resolver.example", endpoint).unwrap(),
            ));
            let client = Client::new();
            let mut route = FixtureRoute;
            let url = "https://origin.example:8443/guide#details";
            assert!(matches!(Url::parse(url), Err(HttpError::InvalidUrl)));
            assert!(matches!(client.get(url, &[]), Err(HttpError::InvalidUrl)));

            let result =
                client.get_happy_eyeballs(url, &[], resolver.clone(), &mut route, Duration::ZERO);
            assert_eq!(result.err(), Some(HappyEyeballsError::Deadline));
            let result = client.get_happy_eyeballs(
                "https://#details",
                &[],
                resolver,
                &mut route,
                Duration::ZERO,
            );
            assert_eq!(
                result.err(),
                Some(HappyEyeballsError::Http(HttpError::InvalidUrl))
            );
        }

        #[test]
        fn client_reports_timed_and_failed_starts_separately_from_deadline() {
            #[derive(Clone, Copy)]
            enum Scenario {
                Timer,
                Failure,
                Deadline,
            }

            #[derive(Clone)]
            struct ReportIo {
                scenario: Scenario,
                initial: Receiver<DnsObservation>,
                first_retired: Shared<AtomicBool>,
            }

            impl RaceIo for ReportIo {
                type Established = ();
                type Response = Text;

                fn discover(
                    &self,
                    _: &Url,
                    _: IoBudget,
                    _: &SocketRoute,
                ) -> Result<DnsDiscovery, DiscoveryError> {
                    Ok(DnsDiscovery::with_queued_answers_for_test(
                        self.initial.clone(),
                    ))
                }

                fn query(
                    &self,
                    _: &DnsQuestion,
                    _: IoBudget,
                    _: &SocketRoute,
                ) -> Result<DnsReply, DnsError> {
                    panic!("the same-name service uses only the initial address lookup");
                }

                fn establish(
                    &self,
                    origin: &str,
                    candidate: Candidate,
                    budget: IoBudget,
                    _: impl FnOnce(),
                    _: &SocketRoute,
                ) -> Result<(), HttpError> {
                    assert_eq!(origin, "origin.example");
                    assert_eq!(candidate.endpoint.port(), 8443);
                    if candidate.endpoint.is_ipv4() {
                        assert!(!matches!(self.scenario, Scenario::Deadline));
                        return Ok(());
                    }
                    if !matches!(self.scenario, Scenario::Failure) {
                        while budget.remaining_millis().is_some() {
                            sleep_millis(1);
                        }
                    }
                    self.first_retired.store(true, Ordering::Release);
                    Err(HttpError::Io)
                }

                fn detach(&self, _: &mut ()) -> Result<(), HttpError> {
                    Ok(())
                }

                fn dispatch_get(
                    &self,
                    _: &Client,
                    origin: &Url,
                    _: &[(&str, &str)],
                    _: (),
                ) -> Result<Text, HttpError> {
                    assert!(self.first_retired.load(Ordering::Acquire));
                    Ok(origin.authority())
                }
            }

            let url = "https://origin.example:8443/";
            let origin = Url::parse(url).unwrap();
            let ipv6: Ipv6Addr = "2001:db8::42".parse().unwrap();
            for (scenario, timeout, expected) in [
                (
                    Scenario::Timer,
                    Duration::from_secs(5),
                    DirectAttemptReason::TimedFallback,
                ),
                (
                    Scenario::Failure,
                    Duration::from_secs(5),
                    DirectAttemptReason::CurrentAttemptFailure,
                ),
                (
                    Scenario::Deadline,
                    Duration::from_millis(800),
                    DirectAttemptReason::Initial,
                ),
            ] {
                let (sender, initial) = blocking_channel(3);
                let question = DnsQuestion::for_https_origin(&origin).unwrap();
                let reply = reply_from_answers(&question, &[]);
                sender
                    .try_send(DnsObservation {
                        question,
                        answer: Ok(DiscoveryAnswer::Reply(reply)),
                    })
                    .unwrap();
                for family in [RecordType::A, RecordType::Aaaa] {
                    let question = DnsQuestion::new(&origin.host, family).unwrap();
                    let ipv6_bytes = ipv6.octets();
                    let answers: &[&[u8]] = match family {
                        RecordType::A if matches!(scenario, Scenario::Deadline) => &[],
                        RecordType::A => &[&[192, 0, 2, 41]],
                        _ => &[&ipv6_bytes],
                    };
                    let reply = reply_from_answers(&question, answers);
                    sender
                        .try_send(DnsObservation {
                            question,
                            answer: Ok(DiscoveryAnswer::Reply(reply)),
                        })
                        .unwrap();
                }
                let io = ReportIo {
                    scenario,
                    initial,
                    first_retired: Shared::new(AtomicBool::new(false)),
                };
                let mut report = DirectAttemptReport::default();
                let client = Client::new();
                let rejected = client.get_happy_eyeballs_with_report_io(
                    url,
                    &[],
                    io.clone(),
                    &mut FixtureRoute,
                    Duration::ZERO,
                    SocketRoute::Runtime,
                    &mut report,
                );
                assert_eq!(rejected.err(), Some(HappyEyeballsError::Deadline));
                assert_eq!(report, DirectAttemptReport::default());

                let result = client.get_happy_eyeballs_with_report_io(
                    url,
                    &[],
                    io.clone(),
                    &mut FixtureRoute,
                    timeout,
                    SocketRoute::Runtime,
                    &mut report,
                );
                assert!(io.first_retired.load(Ordering::Acquire));
                assert_eq!(report.last_started, Some(expected));
                if matches!(scenario, Scenario::Deadline) {
                    assert_eq!(result.err(), Some(HappyEyeballsError::Deadline));
                    assert!(report.deadline_exhausted);
                } else {
                    assert_eq!(
                        result.unwrap(),
                        (
                            Text::from("origin.example:8443"),
                            DirectAddressSource::AddressRecord
                        )
                    );
                    assert!(!report.deadline_exhausted);
                }
            }
        }

        #[test]
        fn public_opt_in_preflight_refuses_padded_fields_and_preserves_the_budget_error() {
            use crate::dns::{DOQ_DEFAULT_PORT, DoqResolver};

            let endpoint = SocketAddr::from(([192, 0, 2, 53], DOQ_DEFAULT_PORT));
            let resolver = Shared::new(EncryptedResolver::Quic(
                DoqResolver::new("resolver.example", endpoint).unwrap(),
            ));
            let url = "https://origin.example:8443/";
            let client = Client::new();
            let mut route = FixtureRoute;
            for value in [
                " text/plain",
                "text/plain ",
                "\ttext/plain",
                "text/plain\t",
                " ",
            ] {
                let result = client.get_happy_eyeballs(
                    url,
                    &[("accept", value)],
                    resolver.clone(),
                    &mut route,
                    Duration::ZERO,
                );
                assert_eq!(
                    result.err(),
                    Some(HappyEyeballsError::Http(HttpError::InvalidUrl))
                );
            }
            let result = Client::new().user_agent("fixture/1 ").get_happy_eyeballs(
                url,
                &[],
                resolver.clone(),
                &mut route,
                Duration::ZERO,
            );
            assert_eq!(
                result.err(),
                Some(HappyEyeballsError::Http(HttpError::InvalidUrl))
            );

            let result = client.get_happy_eyeballs(
                url,
                &[("x-label", "two words"), ("x-empty", "")],
                resolver,
                &mut route,
                Duration::ZERO,
            );
            assert_eq!(result.err(), Some(HappyEyeballsError::Deadline));
        }

        #[test]
        fn client_dispatches_valid_fields_with_the_original_authority() {
            let user_agent = "fixture/1";
            let events = Shared::new(Events {
                expected_user_agent: Some(user_agent),
                ..Events::default()
            });
            let ((endpoint, authority), source) = Client::new()
                .user_agent(user_agent)
                .get_happy_eyeballs_with_io(
                    "https://origin.example:8443/",
                    APPLICATION_HEADERS,
                    InMemoryIo {
                        scenario: Scenario::Ready,
                        events: events.clone(),
                    },
                    &mut FixtureRoute,
                    Duration::from_secs(10),
                    SocketRoute::Runtime,
                )
                .unwrap();
            assert_eq!(endpoint, SocketAddr::from(([192, 0, 2, 42], 9443)));
            assert_eq!(authority, Text::from("origin.example:8443"));
            assert_eq!(source, DirectAddressSource::AddressRecord);
            assert_eq!(events.dispatches.load(Ordering::Relaxed), 1);
        }

        #[test]
        fn client_refuses_declared_fallback_authority_before_discovery() {
            let url = "https://origin.example:8443/";
            let events = Shared::new(Events::default());
            let io = InMemoryIo { scenario: Scenario::Ready, events: events.clone() };
            let mut route = FixtureRoute;
            let client = Client::new();
            let timeout = Duration::from_secs(10);
            for name in ["host", ":authority"] {
                let outcome = client.get_happy_eyeballs_with_io(
                    url,
                    &[(name, "ready.example:9443")],
                    io.clone(),
                    &mut route,
                    timeout,
                    SocketRoute::Runtime,
                );
                assert_eq!(outcome, Err(HappyEyeballsError::Http(HttpError::InvalidUrl)));
            }
            assert_eq!(events.discoveries.load(Ordering::Relaxed), 0);
            assert_eq!(events.attempts.load(Ordering::Relaxed), 0);
            assert_eq!(events.dispatches.load(Ordering::Relaxed), 0);

            let ((endpoint, authority), source) = client
                .get_happy_eyeballs_with_io(
                    url,
                    APPLICATION_HEADERS,
                    io,
                    &mut route,
                    timeout,
                    SocketRoute::Runtime,
                )
                .unwrap();
            assert_eq!(events.discoveries.load(Ordering::Relaxed), 1);
            assert_eq!(events.empty_answers.load(Ordering::Acquire), 2);
            assert_eq!(events.attempts.load(Ordering::Relaxed), 1);
            assert_eq!(events.dispatches.load(Ordering::Relaxed), 1);
            assert_eq!(endpoint, SocketAddr::from(([192, 0, 2, 42], 9443)));
            assert_eq!(authority, Text::from("origin.example:8443"));
            assert_eq!(source, DirectAddressSource::AddressRecord);
        }

        #[test]
        fn client_keeps_winner_after_empty_group_and_pending_lookup() {
            let events = Shared::new(Events::default());
            let ((endpoint, authority), source) = run(Scenario::Ready, events.clone()).unwrap();
            assert_eq!(endpoint, SocketAddr::from(([192, 0, 2, 42], 9443)));
            assert_eq!(authority, Text::from("origin.example:8443"));
            assert_eq!(source, DirectAddressSource::AddressRecord);
            assert_eq!(events.empty_answers.load(Ordering::Acquire), 2);
            assert_eq!(events.attempts.load(Ordering::Relaxed), 1);
            assert_eq!(events.dispatches.load(Ordering::Relaxed), 1);
        }

        #[test]
        fn attempt_report_can_match_for_success_and_route_withdrawal_before_dispatch() {
            struct RouteDuringCleanup<'a> {
                events: &'a Events,
                withdraw: bool,
            }

            impl DirectRoutePolicy for RouteDuringCleanup<'_> {
                fn network_is_current(&mut self) -> bool {
                    !self.withdraw || !self.events.aaaa_joined.load(Ordering::Acquire)
                }

                fn permits_endpoint(
                    &mut self,
                    _: &Url,
                    endpoint: SocketAddr,
                    transport: DirectTransport,
                ) -> bool {
                    endpoint == SocketAddr::from(([192, 0, 2, 42], 9443))
                        && transport == DirectTransport::Tcp
                }

                fn prefer_ipv6(&self) -> bool {
                    false
                }

                fn ipv4_route_available(&self, _: Ipv4Addr) -> bool {
                    true
                }

                fn nat64_prefix(&self) -> Option<Nat64Prefix> {
                    None
                }
            }

            for withdraw in [false, true] {
                let events = Shared::new(Events::default());
                let mut report = DirectAttemptReport::default();
                let outcome = Client::new().get_happy_eyeballs_with_report_io(
                    "https://origin.example:8443/",
                    &[],
                    InMemoryIo { scenario: Scenario::Ready, events: events.clone() },
                    &mut RouteDuringCleanup { events: &events, withdraw },
                    Duration::from_secs(10),
                    SocketRoute::Runtime,
                    &mut report,
                );

                assert_eq!(
                    report,
                    DirectAttemptReport {
                        last_started: Some(DirectAttemptReason::Initial),
                        deadline_exhausted: false,
                    }
                );
                assert_eq!(events.attempts.load(Ordering::Relaxed), 1);
                assert!(events.aaaa_joined.load(Ordering::Acquire));
                if withdraw {
                    assert_eq!(outcome, Err(HappyEyeballsError::NetworkChanged));
                    assert_eq!(events.dispatches.load(Ordering::Relaxed), 0);
                } else {
                    let ((endpoint, authority), source) = outcome.unwrap();
                    assert_eq!(endpoint, SocketAddr::from(([192, 0, 2, 42], 9443)));
                    assert_eq!(authority, Text::from("origin.example:8443"));
                    assert_eq!(source, DirectAddressSource::AddressRecord);
                    assert_eq!(events.dispatches.load(Ordering::Relaxed), 1);
                }
            }
        }

        #[test]
        fn client_rechecks_endpoint_permission_after_winner_cleanup() {
            struct EndpointPolicy<'a> {
                events: &'a Events,
                permit_after_cleanup: bool,
                final_checks: usize,
            }

            impl DirectRoutePolicy for EndpointPolicy<'_> {
                fn network_is_current(&mut self) -> bool {
                    true
                }

                fn permits_endpoint(
                    &mut self,
                    origin: &Url,
                    endpoint: SocketAddr,
                    transport: DirectTransport,
                ) -> bool {
                    assert_eq!(origin.authority(), Text::from("origin.example:8443"));
                    assert_eq!(endpoint, SocketAddr::from(([192, 0, 2, 42], 9443)));
                    assert_eq!(transport, DirectTransport::Tcp);
                    if self.events.aaaa_joined.load(Ordering::Acquire) {
                        self.final_checks += 1;
                        return self.permit_after_cleanup;
                    }
                    true
                }

                fn prefer_ipv6(&self) -> bool {
                    false
                }

                fn ipv4_route_available(&self, _: Ipv4Addr) -> bool {
                    true
                }

                fn nat64_prefix(&self) -> Option<Nat64Prefix> {
                    None
                }
            }

            for permit_after_cleanup in [false, true] {
                let events = Shared::new(Events::default());
                let mut route = EndpointPolicy {
                    events: &events,
                    permit_after_cleanup,
                    final_checks: 0,
                };
                let outcome = Client::new().get_happy_eyeballs_with_io(
                    "https://origin.example:8443/",
                    &[],
                    InMemoryIo { scenario: Scenario::Ready, events: events.clone() },
                    &mut route,
                    Duration::from_secs(10),
                    SocketRoute::Runtime,
                );

                assert_eq!(events.attempts.load(Ordering::Relaxed), 1);
                assert!(events.aaaa_joined.load(Ordering::Acquire));
                assert_eq!(route.final_checks, 1);
                if permit_after_cleanup {
                    assert_eq!(
                        outcome,
                        Ok((
                            (
                                SocketAddr::from(([192, 0, 2, 42], 9443)),
                                Text::from("origin.example:8443"),
                            ),
                            DirectAddressSource::AddressRecord,
                        ))
                    );
                    assert_eq!(events.dispatches.load(Ordering::Relaxed), 1);
                } else {
                    assert_eq!(outcome, Err(HappyEyeballsError::NetworkChanged));
                    assert_eq!(events.dispatches.load(Ordering::Relaxed), 0);
                }
            }
        }

        #[test]
        fn client_rechecks_the_original_owner_socket_provider_at_final_approval() {
            #[derive(Default)]
            struct TestSocketProvider {
                retired: AtomicBool,
                checks: AtomicUsize,
            }

            impl DirectSocketProvider for TestSocketProvider {
                fn is_current(&self) -> bool {
                    self.checks.fetch_add(1, Ordering::Relaxed);
                    !self.retired.load(Ordering::Acquire)
                }

                fn connect_tcp(
                    &self,
                    _: DirectSocketPurpose,
                    _: SocketAddr,
                    _: IoBudget,
                ) -> Result<mrml_runtime::TcpStream, mrml_runtime::NetError> {
                    panic!("the injected transport never opens a TCP socket");
                }

                fn bind_udp(
                    &self,
                    _: DirectSocketPurpose,
                    _: SocketAddr,
                    _: &IoBudget,
                ) -> Result<mrml_runtime::UdpSocket, mrml_runtime::NetError> {
                    panic!("the injected transport never opens a UDP socket");
                }
            }

            struct Route<'a> {
                events: &'a Events,
                provider: &'a TestSocketProvider,
                retire_before_approval: bool,
                checks_at_approval: Option<usize>,
            }

            impl DirectRoutePolicy for Route<'_> {
                fn network_is_current(&mut self) -> bool {
                    true
                }

                fn permits_endpoint(
                    &mut self,
                    origin: &Url,
                    endpoint: SocketAddr,
                    transport: DirectTransport,
                ) -> bool {
                    assert_eq!(origin.authority(), Text::from("origin.example:8443"));
                    assert_eq!(endpoint, SocketAddr::from(([192, 0, 2, 42], 9443)));
                    assert_eq!(transport, DirectTransport::Tcp);
                    if self.events.aaaa_joined.load(Ordering::Acquire) {
                        let checks = self.provider.checks.load(Ordering::Relaxed);
                        assert!(self.checks_at_approval.replace(checks).is_none());
                        if self.retire_before_approval {
                            self.provider.retired.store(true, Ordering::Release);
                        }
                    }
                    true
                }

                fn prefer_ipv6(&self) -> bool {
                    false
                }

                fn ipv4_route_available(&self, _: Ipv4Addr) -> bool {
                    true
                }

                fn nat64_prefix(&self) -> Option<Nat64Prefix> {
                    None
                }
            }

            let original = Shared::new(TestSocketProvider::default());
            let unrelated = Shared::new(TestSocketProvider::default());
            // A second provider stays available, but belongs to a separate selection.
            for (provider, unselected, retire_before_approval) in [
                (&original, &unrelated, false),
                (&original, &unrelated, true),
                (&unrelated, &original, false),
            ] {
                let events = Shared::new(Events::default());
                let mut route = Route {
                    events: &events,
                    provider,
                    retire_before_approval,
                    checks_at_approval: None,
                };
                let other_checks = unselected.checks.load(Ordering::Relaxed);
                let outcome = Client::new().get_happy_eyeballs_with_io(
                    "https://origin.example:8443/",
                    &[],
                    InMemoryIo { scenario: Scenario::Ready, events: events.clone() },
                    &mut route,
                    Duration::from_secs(10),
                    SocketRoute::Owner(provider.clone()),
                );

                assert_eq!(events.attempts.load(Ordering::Relaxed), 1);
                assert!(events.aaaa_joined.load(Ordering::Acquire));
                assert_eq!(
                    provider.checks.load(Ordering::Relaxed),
                    route.checks_at_approval.expect("endpoint reached final approval") + 1
                );
                assert_eq!(unselected.checks.load(Ordering::Relaxed), other_checks);
                if retire_before_approval {
                    assert_eq!(outcome, Err(HappyEyeballsError::NetworkChanged));
                    assert_eq!(events.dispatches.load(Ordering::Relaxed), 0);
                } else {
                    assert_eq!(
                        outcome,
                        Ok((
                            (
                                SocketAddr::from(([192, 0, 2, 42], 9443)),
                                Text::from("origin.example:8443"),
                            ),
                            DirectAddressSource::AddressRecord,
                        ))
                    );
                    assert_eq!(events.dispatches.load(Ordering::Relaxed), 1);
                }
            }
        }

        #[test]
        fn client_interleaves_and_refreshes_while_the_preferred_service_is_unresolved() {
            use crate::dns::reply_from_answers_with_ttl;
            use mrml_runtime::SpinMutex;

            struct Events {
                budget: SpinMutex<Option<IoBudget>>,
                attempts: SpinMutex<Vector<SocketAddr>>,
                preferred_pending: AtomicUsize,
                preferred_stopped: AtomicUsize,
                refreshes: AtomicUsize,
                fresh_started: AtomicBool,
                retired: AtomicUsize,
            }

            #[derive(Clone)]
            struct CombinedIo {
                answers: Receiver<DnsObservation>,
                events: Shared<Events>,
            }

            fn original() -> SocketAddr {
                SocketAddr::from(([192, 0, 2, 41], 9443))
            }

            fn second_ipv4() -> SocketAddr {
                SocketAddr::from(([192, 0, 2, 42], 9443))
            }

            fn first_ipv6() -> Ipv6Addr {
                "2001:db8::41".parse().unwrap()
            }

            fn fresh_ipv6() -> Ipv6Addr {
                "2001:db8::42".parse().unwrap()
            }

            impl RaceIo for CombinedIo {
                type Established = SocketAddr;
                type Response = (SocketAddr, Text);

                fn discover(
                    &self,
                    _: &Url,
                    budget: IoBudget,
                    _: &SocketRoute,
                ) -> Result<DnsDiscovery, DiscoveryError> {
                    *self.events.budget.lock() = Some(budget);
                    Ok(DnsDiscovery::with_queued_answers_for_test(self.answers.clone()))
                }

                fn query(
                    &self,
                    question: &DnsQuestion,
                    budget: IoBudget,
                    _: &SocketRoute,
                ) -> Result<DnsReply, DnsError> {
                    if question.name() == &DnsName::parse("preferred.example").unwrap() {
                        self.events.preferred_pending.fetch_add(1, Ordering::AcqRel);
                        while budget.remaining_millis().is_some() {
                            sleep_millis(1);
                        }
                        assert!(budget.elapsed() < budget.duration());
                        self.events.preferred_stopped.fetch_add(1, Ordering::AcqRel);
                        return Err(DnsError::DiscoveryCancelled);
                    }
                    assert_eq!(question.name(), &DnsName::parse("origin.example").unwrap());
                    assert_eq!(question.record_type(), RecordType::Aaaa);
                    assert_eq!(self.events.refreshes.fetch_add(1, Ordering::AcqRel), 0);
                    Ok(reply_from_answers(
                        question,
                        &[&first_ipv6().octets(), &fresh_ipv6().octets()],
                    ))
                }

                fn establish(
                    &self,
                    host: &str,
                    candidate: Candidate,
                    budget: IoBudget,
                    _: impl FnOnce(),
                    _: &SocketRoute,
                ) -> Result<SocketAddr, HttpError> {
                    assert_eq!(host, "origin.example");
                    assert_eq!(candidate.transport, DirectTransport::Tcp);
                    assert!(candidate.require_alpn);
                    assert_eq!(candidate.address_source, DirectAddressSource::AddressRecord);
                    self.events.attempts.lock().push(candidate.endpoint);

                    if candidate.endpoint == original() {
                        assert!(budget.elapsed() >= RESOLUTION_DELAY);
                        while !self.events.fresh_started.load(Ordering::Acquire) {
                            if budget.remaining_millis().is_none() {
                                return Err(HttpError::Io);
                            }
                            sleep_millis(1);
                        }
                        return Ok(candidate.endpoint);
                    }
                    if candidate.endpoint == second_ipv4() {
                        return Err(HttpError::Io);
                    }
                    if candidate.endpoint.ip() == IpAddr::V6(fresh_ipv6()) {
                        self.events.fresh_started.store(true, Ordering::Release);
                    } else {
                        assert_eq!(candidate.endpoint, SocketAddr::new(first_ipv6().into(), 9443));
                    }
                    while budget.remaining_millis().is_some() {
                        sleep_millis(1);
                    }
                    assert!(budget.elapsed() < budget.duration());
                    self.events.retired.fetch_add(1, Ordering::AcqRel);
                    Err(HttpError::Io)
                }

                fn detach(&self, winner: &mut SocketAddr) -> Result<(), HttpError> {
                    assert_eq!(*winner, original());
                    assert_eq!(self.events.preferred_stopped.load(Ordering::Acquire), 0);
                    Ok(())
                }

                fn dispatch_get(
                    &self,
                    _: &Client,
                    origin: &Url,
                    _: &[(&str, &str)],
                    winner: SocketAddr,
                ) -> Result<Self::Response, HttpError> {
                    assert_eq!(self.events.retired.load(Ordering::Acquire), 2);
                    assert_eq!(self.events.preferred_stopped.load(Ordering::Acquire), 2);
                    Ok((winner, origin.authority()))
                }
            }

            struct SplitRoute {
                sender: Sender<DnsObservation>,
                late: Option<DnsQuestion>,
                events: Shared<Events>,
            }

            impl DirectRoutePolicy for SplitRoute {
                fn network_is_current(&mut self) -> bool {
                    true
                }

                fn permits_endpoint(
                    &mut self,
                    _: &Url,
                    endpoint: SocketAddr,
                    _: DirectTransport,
                ) -> bool {
                    if endpoint == second_ipv4() && let Some(question) = self.late.take() {
                        let mut reply = reply_from_answers_with_ttl(
                            &question,
                            &[&first_ipv6().octets()],
                            1,
                        );
                        let now = self.events.budget.lock().as_ref().unwrap().elapsed();
                        reply.stamp_discovery_receipt(now);
                        self.sender.try_send(DnsObservation {
                            question,
                            answer: Ok(DiscoveryAnswer::Reply(reply)),
                        })
                        .unwrap();
                    }
                    true
                }

                fn prefer_ipv6(&self) -> bool {
                    false
                }

                fn ipv4_route_available(&self, _: Ipv4Addr) -> bool {
                    true
                }

                fn nat64_prefix(&self) -> Option<Nat64Prefix> {
                    None
                }
            }

            let url = "https://origin.example:9443/";
            let origin = Url::parse(url).unwrap();
            let events = Shared::new(Events {
                budget: SpinMutex::new(None),
                attempts: SpinMutex::new(Vector::new()),
                preferred_pending: AtomicUsize::new(0),
                preferred_stopped: AtomicUsize::new(0),
                refreshes: AtomicUsize::new(0),
                fresh_started: AtomicBool::new(false),
                retired: AtomicUsize::new(0),
            });
            let (sender, answers) = blocking_channel(3);
            let https = DnsQuestion::for_https_origin(&origin).unwrap();
            let service = reply_from_answers(
                &https,
                &[
                    b"\0\x01\x09preferred\x07example\0",
                    b"\0\x02\0\0\x01\0\x03\x02h2\0\x02\0\0\0\x03\0\x02\x24\xe3",
                ],
            );
            sender.try_send(DnsObservation {
                question: https,
                answer: Ok(DiscoveryAnswer::Reply(service)),
            })
            .unwrap();
            let a = DnsQuestion::new(&origin.host, RecordType::A).unwrap();
            let mut addresses = reply_from_answers(&a, &[&[192, 0, 2, 41], &[192, 0, 2, 42]]);
            addresses.stamp_discovery_receipt(Duration::ZERO);
            sender.try_send(DnsObservation {
                question: a,
                answer: Ok(DiscoveryAnswer::Reply(addresses)),
            })
            .unwrap();
            let mut route = SplitRoute {
                sender,
                late: Some(DnsQuestion::new(&origin.host, RecordType::Aaaa).unwrap()),
                events: events.clone(),
            };

            let ((winner, authority), source) = Client::new()
                .get_happy_eyeballs_with_io(
                    url,
                    &[],
                    CombinedIo { answers, events: events.clone() },
                    &mut route,
                    Duration::from_secs(10),
                    SocketRoute::Runtime,
                )
                .unwrap();
            assert_eq!(winner, original());
            assert_eq!(authority, Text::from("origin.example:9443"));
            assert_eq!(source, DirectAddressSource::AddressRecord);
            assert_eq!(events.preferred_pending.load(Ordering::Acquire), 2);
            assert_eq!(events.refreshes.load(Ordering::Acquire), 1);
            assert_eq!(
                &events.attempts.lock()[..],
                &[
                    original(),
                    SocketAddr::new(first_ipv6().into(), 9443),
                    second_ipv4(),
                    SocketAddr::new(fresh_ipv6().into(), 9443),
                ]
            );
        }


        #[test]
        fn preferred_and_backup_attempts_drain_on_binding_expiry_or_keep_the_started_winner() {
            use crate::dns::reply_from_answers_with_ttl;
            use mrml_runtime::SpinMutex;

            fn preferred() -> SocketAddr {
                "[2001:db8::41]:9444".parse().unwrap()
            }

            fn backup() -> SocketAddr {
                SocketAddr::from(([192, 0, 2, 42], 9443))
            }

            struct Events {
                attempts: SpinMutex<Vector<SocketAddr>>,
                lookup_pending: AtomicBool,
                lookup_cancelled: AtomicBool,
                preferred_failed: AtomicBool,
                backup_cancelled: AtomicBool,
                dispatches: AtomicUsize,
            }

            #[derive(Clone)]
            struct ExpiryIo {
                initial: Receiver<DnsObservation>,
                events: Shared<Events>,
                preferred_wins: bool,
            }

            impl RaceIo for ExpiryIo {
                type Established = SocketAddr;
                type Response = (SocketAddr, Text);

                fn discover(
                    &self,
                    _: &Url,
                    _: IoBudget,
                    _: &SocketRoute,
                ) -> Result<DnsDiscovery, DiscoveryError> {
                    Ok(DnsDiscovery::with_queued_answers_for_test(self.initial.clone()))
                }

                fn query(
                    &self,
                    question: &DnsQuestion,
                    budget: IoBudget,
                    _: &SocketRoute,
                ) -> Result<DnsReply, DnsError> {
                    if question.name() == &DnsName::parse("preferred.example").unwrap() {
                        if question.record_type() == RecordType::Aaaa {
                            let ip: Ipv6Addr = "2001:db8::41".parse().unwrap();
                            return Ok(reply_from_answers(question, &[&ip.octets()]));
                        }
                        self.events.lookup_pending.store(true, Ordering::Release);
                        while budget.remaining_millis().is_some() {
                            sleep_millis(1);
                        }
                        self.events.lookup_cancelled.store(
                            budget.elapsed() < budget.duration(),
                            Ordering::Release,
                        );
                        return Err(DnsError::DiscoveryCancelled);
                    }
                    assert_eq!(question.name(), &DnsName::parse("backup.example").unwrap());
                    if question.record_type() == RecordType::A {
                        Ok(reply_from_answers(question, &[&[192, 0, 2, 42]]))
                    } else {
                        Ok(reply_from_answers(question, &[]))
                    }
                }

                fn establish(
                    &self,
                    origin: &str,
                    candidate: Candidate,
                    budget: IoBudget,
                    _: impl FnOnce(),
                    _: &SocketRoute,
                ) -> Result<SocketAddr, HttpError> {
                    assert_eq!(origin, "origin.example");
                    assert_eq!(candidate.transport, DirectTransport::Tcp);
                    assert!(candidate.require_alpn);
                    assert!(budget.elapsed() < Duration::from_secs(1));
                    self.events.attempts.lock().push(candidate.endpoint);

                    if candidate.endpoint == preferred() {
                        while budget.elapsed() < Duration::from_secs(1)
                            || !self.events.lookup_pending.load(Ordering::Acquire)
                            || self.events.attempts.lock().len() < 2
                        {
                            if budget.remaining_millis().is_none() {
                                return Err(HttpError::Io);
                            }
                            sleep_millis(1);
                        }
                        if self.preferred_wins {
                            return Ok(candidate.endpoint);
                        }
                        self.events.preferred_failed.store(true, Ordering::Release);
                        return Err(HttpError::Io);
                    }
                    assert_eq!(candidate.endpoint, backup());
                    if self.preferred_wins {
                        while budget.remaining_millis().is_some() {
                            sleep_millis(1);
                        }
                        self.events.backup_cancelled.store(
                            budget.elapsed() < budget.duration(),
                            Ordering::Release,
                        );
                    } else {
                        while !self.events.preferred_failed.load(Ordering::Acquire) {
                            if budget.remaining_millis().is_none() {
                                return Err(HttpError::Io);
                            }
                            sleep_millis(1);
                        }
                        assert!(!self.events.lookup_cancelled.load(Ordering::Acquire));
                    }
                    Err(HttpError::Io)
                }

                fn detach(&self, winner: &mut SocketAddr) -> Result<(), HttpError> {
                    assert_eq!(*winner, preferred());
                    assert!(!self.events.lookup_cancelled.load(Ordering::Acquire));
                    Ok(())
                }

                fn dispatch_get(
                    &self,
                    _: &Client,
                    origin: &Url,
                    _: &[(&str, &str)],
                    winner: SocketAddr,
                ) -> Result<Self::Response, HttpError> {
                    assert!(self.events.backup_cancelled.load(Ordering::Acquire));
                    assert!(self.events.lookup_cancelled.load(Ordering::Acquire));
                    self.events.dispatches.fetch_add(1, Ordering::AcqRel);
                    Ok((winner, origin.authority()))
                }
            }

            let url = "https://origin.example:8443/";
            let origin = Url::parse(url).unwrap();
            for preferred_wins in [false, true] {
                let events = Shared::new(Events {
                    attempts: SpinMutex::new(Vector::new()),
                    lookup_pending: AtomicBool::new(false),
                    lookup_cancelled: AtomicBool::new(false),
                    preferred_failed: AtomicBool::new(false),
                    backup_cancelled: AtomicBool::new(false),
                    dispatches: AtomicUsize::new(0),
                });
                let (sender, initial) = blocking_channel(3);
                let https = DnsQuestion::for_https_origin(&origin).unwrap();
                let mut service = reply_from_answers_with_ttl(
                    &https,
                    &[
                        b"\0\x01\x09preferred\x07example\0\0\x01\0\x03\x02h2\0\x02\0\0\0\x03\0\x02\x24\xe4",
                        b"\0\x02\x06backup\x07example\0\0\x01\0\x03\x02h2\0\x02\0\0\0\x03\0\x02\x24\xe3",
                    ],
                    1,
                );
                service.stamp_discovery_receipt(Duration::ZERO);
                sender.try_send(DnsObservation {
                    question: https,
                    answer: Ok(DiscoveryAnswer::Reply(service)),
                })
                .unwrap();
                for family in [RecordType::A, RecordType::Aaaa] {
                    let question = DnsQuestion::new(&origin.host, family).unwrap();
                    let reply = reply_from_answers(&question, &[]);
                    sender.try_send(DnsObservation {
                        question,
                        answer: Ok(DiscoveryAnswer::Reply(reply)),
                    })
                    .unwrap();
                }

                let result = Client::new().get_happy_eyeballs_with_io(
                    url,
                    &[],
                    ExpiryIo { initial, events: events.clone(), preferred_wins },
                    &mut FixtureRoute,
                    Duration::from_secs(10),
                    SocketRoute::Runtime,
                );
                if preferred_wins {
                    let ((winner, authority), source) = result.unwrap();
                    assert_eq!(winner, preferred());
                    assert_eq!(authority, Text::from("origin.example:8443"));
                    assert_eq!(source, DirectAddressSource::AddressRecord);
                } else {
                    assert_eq!(result.err(), Some(HappyEyeballsError::NoConnection));
                }
                assert_eq!(&events.attempts.lock()[..], &[preferred(), backup()]);
                assert!(events.lookup_cancelled.load(Ordering::Acquire));
                assert_eq!(events.dispatches.load(Ordering::Acquire), usize::from(preferred_wins));
            }
        }


        #[test]
        fn expired_service_drains_lookup_after_failure_and_preserves_an_active_winner() {
            use crate::dns::reply_from_answers_with_ttl;

            #[derive(Default)]
            struct ExpiryEvents {
                lookup_pending: AtomicBool,
                lookup_cancelled: AtomicBool,
                attempts: AtomicUsize,
                dispatches: AtomicUsize,
            }

            #[derive(Clone)]
            struct ExpiringIo {
                initial: Receiver<DnsObservation>,
                events: Shared<ExpiryEvents>,
                succeeds: bool,
            }

            impl RaceIo for ExpiringIo {
                type Established = SocketAddr;
                type Response = (SocketAddr, Text);

                fn discover(
                    &self,
                    _: &Url,
                    _: IoBudget,
                    _: &SocketRoute,
                ) -> Result<DnsDiscovery, DiscoveryError> {
                    Ok(DnsDiscovery::with_queued_answers_for_test(self.initial.clone()))
                }

                fn query(
                    &self,
                    question: &DnsQuestion,
                    budget: IoBudget,
                    _: &SocketRoute,
                ) -> Result<DnsReply, DnsError> {
                    assert_eq!(question.name(), &DnsName::parse("edge.example").unwrap());
                    if question.record_type() == RecordType::A {
                        return Ok(reply_from_answers(question, &[&[192, 0, 2, 41]]));
                    }
                    assert_eq!(question.record_type(), RecordType::Aaaa);
                    self.events.lookup_pending.store(true, Ordering::Release);
                    while budget.remaining_millis().is_some() {
                        sleep_millis(1);
                    }
                    self.events.lookup_cancelled.store(
                        budget.elapsed() < budget.duration(),
                        Ordering::Release,
                    );
                    Err(DnsError::DiscoveryCancelled)
                }

                fn establish(
                    &self,
                    host: &str,
                    candidate: Candidate,
                    budget: IoBudget,
                    _: impl FnOnce(),
                    _: &SocketRoute,
                ) -> Result<SocketAddr, HttpError> {
                    assert_eq!(host, "origin.example");
                    assert_eq!(candidate.endpoint, SocketAddr::from(([192, 0, 2, 41], 9444)));
                    assert!(candidate.require_alpn);
                    self.events.attempts.fetch_add(1, Ordering::AcqRel);
                    while budget.elapsed() < Duration::from_secs(1)
                        || !self.events.lookup_pending.load(Ordering::Acquire)
                    {
                        if budget.remaining_millis().is_none() {
                            return Err(HttpError::Io);
                        }
                        sleep_millis(1);
                    }
                    if self.succeeds { Ok(candidate.endpoint) } else { Err(HttpError::Io) }
                }

                fn detach(&self, _: &mut SocketAddr) -> Result<(), HttpError> {
                    Ok(())
                }

                fn dispatch_get(
                    &self,
                    _: &Client,
                    origin: &Url,
                    _: &[(&str, &str)],
                    winner: SocketAddr,
                ) -> Result<Self::Response, HttpError> {
                    assert!(self.events.lookup_cancelled.load(Ordering::Acquire));
                    self.events.dispatches.fetch_add(1, Ordering::AcqRel);
                    Ok((winner, origin.authority()))
                }
            }

            let url = "https://origin.example:8443/";
            let origin = Url::parse(url).unwrap();
            for succeeds in [false, true] {
                let (sender, initial) = blocking_channel(3);
                let https = DnsQuestion::for_https_origin(&origin).unwrap();
                let mut service = reply_from_answers_with_ttl(
                    &https,
                    &[b"\0\x01\x04edge\x07example\0\0\x01\0\x03\x02h2\0\x02\0\0\0\x03\0\x02\x24\xe4"],
                    1,
                );
                service.stamp_discovery_receipt(Duration::ZERO);
                sender.try_send(DnsObservation {
                    question: https,
                    answer: Ok(DiscoveryAnswer::Reply(service)),
                })
                .unwrap();
                for family in [RecordType::A, RecordType::Aaaa] {
                    let question = DnsQuestion::new(&origin.host, family).unwrap();
                    let reply = reply_from_answers(&question, &[]);
                    sender.try_send(DnsObservation {
                        question,
                        answer: Ok(DiscoveryAnswer::Reply(reply)),
                    })
                    .unwrap();
                }

                let events = Shared::new(ExpiryEvents::default());
                let result = Client::new().get_happy_eyeballs_with_io(
                    url,
                    &[],
                    ExpiringIo { initial, events: events.clone(), succeeds },
                    &mut FixtureRoute,
                    Duration::from_secs(10),
                    SocketRoute::Runtime,
                );
                if succeeds {
                    let ((endpoint, authority), source) = result.unwrap();
                    assert_eq!(endpoint, SocketAddr::from(([192, 0, 2, 41], 9444)));
                    assert_eq!(authority, Text::from("origin.example:8443"));
                    assert_eq!(source, DirectAddressSource::AddressRecord);
                } else {
                    assert_eq!(result.err(), Some(HappyEyeballsError::NoConnection));
                }
                assert!(
                    events.lookup_cancelled.load(Ordering::Acquire),
                    "an unusable service must stop its pending lookup before the query cap"
                );
                assert_eq!(events.attempts.load(Ordering::Acquire), 1);
                assert_eq!(events.dispatches.load(Ordering::Acquire), usize::from(succeeds));
            }
        }


        #[test]
        fn client_reconciles_crossed_hints_and_refreshes_both_families_within_deadline() {
            use crate::dns::reply_from_answers_with_ttl;

            const BUDGET: Duration = Duration::from_millis(2500);

            #[derive(Default)]
            struct Timeline {
                edge_aaaa_received_micros: AtomicUsize,
                original_started: AtomicBool,
                original_cancelled: AtomicUsize,
                a_queries: AtomicUsize,
                aaaa_queries: AtomicUsize,
                aaaa_cancelled: AtomicBool,
                fresh_started: AtomicBool,
                late_completion: AtomicBool,
                dispatched: AtomicBool,
            }

            #[derive(Clone)]
            struct CrossedDiscovery {
                initial: Receiver<DnsObservation>,
                timeline: Shared<Timeline>,
                finish_late: bool,
            }

            impl RaceIo for CrossedDiscovery {
                type Established = SocketAddr;
                type Response = (SocketAddr, Text);

                fn discover(
                    &self,
                    _: &Url,
                    _: IoBudget,
                    _: &SocketRoute,
                ) -> Result<DnsDiscovery, DiscoveryError> {
                    Ok(DnsDiscovery::with_queued_answers_for_test(
                        self.initial.clone(),
                    ))
                }

                fn query(
                    &self,
                    question: &DnsQuestion,
                    budget: IoBudget,
                    _: &SocketRoute,
                ) -> Result<DnsReply, DnsError> {
                    assert_eq!(question.name(), &DnsName::parse("edge.example").unwrap());
                    assert_eq!(budget.duration(), BUDGET);
                    match question.record_type() {
                        RecordType::Aaaa => {
                            let calls = self.timeline.aaaa_queries.fetch_add(1, Ordering::AcqRel);
                            if calls == 0 {
                                while budget.elapsed() < Duration::from_millis(40) {
                                    sleep_millis(1);
                                }
                                let original: Ipv6Addr = "2001:db8::41".parse().unwrap();
                                let reply =
                                    reply_from_answers_with_ttl(question, &[&original.octets()], 1);
                                self.timeline.edge_aaaa_received_micros.store(
                                    usize::try_from(budget.elapsed().as_micros()).unwrap(),
                                    Ordering::Release,
                                );
                                return Ok(reply);
                            }
                            assert_eq!(calls, 1);
                            while budget.remaining_millis().is_some() {
                                sleep_millis(1);
                            }
                            self.timeline.aaaa_cancelled.store(true, Ordering::Release);
                            Err(DnsError::DiscoveryCancelled)
                        }
                        RecordType::A => {
                            let calls = self.timeline.a_queries.fetch_add(1, Ordering::AcqRel);
                            if calls == 0 {
                                while !self.timeline.original_started.load(Ordering::Acquire) {
                                    if budget.remaining_millis().is_none() {
                                        return Err(DnsError::DiscoveryCancelled);
                                    }
                                    sleep_millis(1);
                                }
                                return Ok(reply_from_answers_with_ttl(
                                    question,
                                    &[&[192, 0, 2, 41]],
                                    1,
                                ));
                            }
                            assert_eq!(calls, 1);
                            while self.timeline.aaaa_queries.load(Ordering::Acquire) != 2 {
                                if budget.remaining_millis().is_none() {
                                    return Err(DnsError::DiscoveryCancelled);
                                }
                                sleep_millis(1);
                            }
                            assert!(!self.timeline.aaaa_cancelled.load(Ordering::Acquire));
                            Ok(reply_from_answers(question, &[&[192, 0, 2, 42]]))
                        }
                        RecordType::Https => panic!("the admitted HTTPS binding is not refreshed"),
                    }
                }

                fn establish(
                    &self,
                    origin: &str,
                    candidate: Candidate,
                    budget: IoBudget,
                    _: impl FnOnce(),
                    _: &SocketRoute,
                ) -> Result<SocketAddr, HttpError> {
                    assert_eq!(origin, "origin.example");
                    assert_eq!(budget.duration(), BUDGET);
                    assert_eq!(candidate.endpoint.port(), 9443);
                    assert!(candidate.require_alpn);
                    assert_eq!(candidate.address_source, DirectAddressSource::AddressRecord);
                    let fresh = SocketAddr::from(([192, 0, 2, 42], 9443));
                    if candidate.endpoint == fresh {
                        self.timeline.fresh_started.store(true, Ordering::Release);
                        if self.finish_late {
                            while budget.remaining_millis().is_some() {
                                sleep_millis(1);
                            }
                            assert!(budget.elapsed() >= BUDGET);
                            self.timeline.late_completion.store(true, Ordering::Release);
                        }
                        return Ok(fresh);
                    }

                    if !self.timeline.original_started.swap(true, Ordering::AcqRel) {
                        assert_eq!(candidate.endpoint, "[2001:db8::41]:9443".parse().unwrap());
                        let received = self
                            .timeline
                            .edge_aaaa_received_micros
                            .load(Ordering::Acquire);
                        assert_ne!(received, 0);
                        let received = Duration::from_micros(received as u64);
                        // The crossed, unusable hint must not consume any of the real wait.
                        assert!(budget.elapsed() >= received + RESOLUTION_DELAY);
                    } else {
                        assert_eq!(
                            candidate.endpoint,
                            SocketAddr::from(([192, 0, 2, 41], 9443))
                        );
                    }
                    while budget.remaining_millis().is_some() {
                        sleep_millis(1);
                    }
                    self.timeline
                        .original_cancelled
                        .fetch_add(1, Ordering::AcqRel);
                    Err(HttpError::Io)
                }

                fn detach(&self, _: &mut SocketAddr) -> Result<(), HttpError> {
                    Ok(())
                }

                fn dispatch_get(
                    &self,
                    _: &Client,
                    origin: &Url,
                    _: &[(&str, &str)],
                    winner: SocketAddr,
                ) -> Result<Self::Response, HttpError> {
                    assert!(!self.finish_late);
                    assert!(self.timeline.aaaa_cancelled.load(Ordering::Acquire));
                    assert_eq!(self.timeline.original_cancelled.load(Ordering::Acquire), 2);
                    self.timeline.dispatched.store(true, Ordering::Release);
                    Ok((winner, origin.authority()))
                }
            }

            let url = "https://origin.example:8443/";
            let origin = Url::parse(url).unwrap();
            for finish_late in [false, true] {
                let (sender, initial) = blocking_channel(3);
                let question = DnsQuestion::for_https_origin(&origin).unwrap();
                let mut service = reply_from_answers(
                    &question,
                    &[
                        b"\0\x01\0\0\x04\0\x04\xc0\0\x02\x09",
                        b"\0\x02\x04edge\x07example\0\0\x01\0\x03\x02h2\0\x02\0\0\0\x03\0\x02\x24\xe3",
                    ],
                );
                // Drain the HTTPS result before the already-received empty A result.
                service.stamp_discovery_receipt(Duration::from_millis(1));
                sender
                    .try_send(DnsObservation {
                        question,
                        answer: Ok(DiscoveryAnswer::Reply(service)),
                    })
                    .unwrap();
                for family in [RecordType::A, RecordType::Aaaa] {
                    let question = DnsQuestion::new(&origin.host, family).unwrap();
                    let mut reply = reply_from_answers(&question, &[]);
                    reply.stamp_discovery_receipt(Duration::ZERO);
                    sender
                        .try_send(DnsObservation {
                            question,
                            answer: Ok(DiscoveryAnswer::Reply(reply)),
                        })
                        .unwrap();
                }

                let timeline = Shared::new(Timeline::default());
                let result = Client::new().get_happy_eyeballs_with_io(
                    url,
                    &[],
                    CrossedDiscovery {
                        initial,
                        timeline: timeline.clone(),
                        finish_late,
                    },
                    &mut FixtureRoute,
                    BUDGET,
                    SocketRoute::Runtime,
                );
                assert_eq!(timeline.a_queries.load(Ordering::Acquire), 2);
                assert_eq!(timeline.aaaa_queries.load(Ordering::Acquire), 2);
                assert!(timeline.fresh_started.load(Ordering::Acquire));
                assert!(timeline.aaaa_cancelled.load(Ordering::Acquire));
                assert_eq!(timeline.original_cancelled.load(Ordering::Acquire), 2);
                assert_eq!(timeline.dispatched.load(Ordering::Acquire), !finish_late);
                assert_eq!(
                    timeline.late_completion.load(Ordering::Acquire),
                    finish_late
                );
                if finish_late {
                    assert_eq!(result.err(), Some(HappyEyeballsError::Deadline));
                } else {
                    let ((winner, authority), source) = result.unwrap();
                    assert_eq!(winner, SocketAddr::from(([192, 0, 2, 42], 9443)));
                    assert_eq!(authority, Text::from("origin.example:8443"));
                    assert_eq!(source, DirectAddressSource::AddressRecord);
                }
            }
        }

        #[test]
        fn client_uses_the_positive_family_when_the_other_refresh_is_empty() {
            use crate::dns::reply_from_answers_with_ttl;

            const BUDGET: Duration = Duration::from_millis(2500);
            const ORIGINAL_V4: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 41);
            const FRESH_V4: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 42);
            const ORIGINAL_V6: Ipv6Addr = Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 0x41);
            const FRESH_V6: Ipv6Addr = Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 0x42);

            #[derive(Default)]
            struct Events {
                refreshes: [AtomicUsize; 2],
                empty_prepared: AtomicBool,
                original_started: [AtomicBool; 2],
                original_retired: AtomicUsize,
            }

            #[derive(Clone)]
            struct MixedRefreshIo {
                initial: Receiver<DnsObservation>,
                positive_family: RecordType,
                events: Shared<Events>,
            }

            fn family_index(family: RecordType) -> usize {
                match family {
                    RecordType::A => 0,
                    RecordType::Aaaa => 1,
                    RecordType::Https => panic!("only address records can be refreshed"),
                }
            }

            impl RaceIo for MixedRefreshIo {
                type Established = SocketAddr;
                type Response = (SocketAddr, Text);

                fn discover(
                    &self,
                    _: &Url,
                    _: IoBudget,
                    _: &SocketRoute,
                ) -> Result<DnsDiscovery, DiscoveryError> {
                    Ok(DnsDiscovery::with_queued_answers_for_test(
                        self.initial.clone(),
                    ))
                }

                fn query(
                    &self,
                    question: &DnsQuestion,
                    budget: IoBudget,
                    _: &SocketRoute,
                ) -> Result<DnsReply, DnsError> {
                    assert_eq!(question.name(), &DnsName::parse("origin.example").unwrap());
                    assert_eq!(budget.duration(), BUDGET);
                    let family = question.record_type();
                    let index = family_index(family);
                    assert_eq!(
                        self.events.refreshes[index].fetch_add(1, Ordering::AcqRel),
                        0
                    );

                    if family != self.positive_family {
                        let empty = reply_from_answers(question, &[]);
                        self.events.empty_prepared.store(true, Ordering::Release);
                        return Ok(empty);
                    }
                    while !self.events.empty_prepared.load(Ordering::Acquire) {
                        if budget.remaining_millis().is_none() {
                            return Err(DnsError::DiscoveryCancelled);
                        }
                        sleep_millis(1);
                    }
                    let reply = match family {
                        RecordType::A => reply_from_answers(question, &[&FRESH_V4.octets()]),
                        RecordType::Aaaa => reply_from_answers(question, &[&FRESH_V6.octets()]),
                        RecordType::Https => unreachable!(),
                    };
                    Ok(reply)
                }

                fn establish(
                    &self,
                    origin: &str,
                    candidate: Candidate,
                    budget: IoBudget,
                    _: impl FnOnce(),
                    _: &SocketRoute,
                ) -> Result<SocketAddr, HttpError> {
                    assert_eq!(origin, "origin.example");
                    assert_eq!(budget.duration(), BUDGET);
                    assert_eq!(candidate.endpoint.port(), 8443);
                    assert_eq!(candidate.transport, DirectTransport::Tcp);
                    assert_eq!(candidate.address_source, DirectAddressSource::AddressRecord);
                    assert!(candidate.require_alpn);

                    let index = match candidate.endpoint.ip() {
                        IpAddr::V4(ip) if ip == ORIGINAL_V4 => 0,
                        IpAddr::V6(ip) if ip == ORIGINAL_V6 => 1,
                        IpAddr::V4(ip) if ip == FRESH_V4 => {
                            assert_eq!(self.positive_family, RecordType::A);
                            assert!(budget.elapsed() < BUDGET);
                            return Ok(candidate.endpoint);
                        }
                        IpAddr::V6(ip) if ip == FRESH_V6 => {
                            assert_eq!(self.positive_family, RecordType::Aaaa);
                            assert!(budget.elapsed() < BUDGET);
                            return Ok(candidate.endpoint);
                        }
                        _ => {
                            panic!("the fixture only permits its original and refreshed addresses")
                        }
                    };
                    assert!(!self.events.original_started[index].swap(true, Ordering::AcqRel));
                    while budget.remaining_millis().is_some() {
                        sleep_millis(1);
                    }
                    self.events.original_retired.fetch_add(1, Ordering::AcqRel);
                    Err(HttpError::Io)
                }

                fn detach(&self, _: &mut SocketAddr) -> Result<(), HttpError> {
                    Ok(())
                }

                fn dispatch_get(
                    &self,
                    _: &Client,
                    origin: &Url,
                    _: &[(&str, &str)],
                    winner: SocketAddr,
                ) -> Result<Self::Response, HttpError> {
                    assert_eq!(self.events.original_retired.load(Ordering::Acquire), 2);
                    assert_eq!(self.events.refreshes[0].load(Ordering::Acquire), 1);
                    assert_eq!(self.events.refreshes[1].load(Ordering::Acquire), 1);
                    Ok((winner, origin.authority()))
                }
            }

            let url = "https://origin.example:8443/";
            let origin = Url::parse(url).unwrap();
            let original_v4 = ORIGINAL_V4.octets();
            let original_v6 = ORIGINAL_V6.octets();
            for (positive_family, expected) in [
                (RecordType::A, IpAddr::V4(FRESH_V4)),
                (RecordType::Aaaa, IpAddr::V6(FRESH_V6)),
            ] {
                let (sender, initial) = blocking_channel(3);
                let question = DnsQuestion::for_https_origin(&origin).unwrap();
                let mut binding =
                    reply_from_answers(&question, &[b"\0\x01\0\0\x01\0\x03\x02h2\0\x02\0\0"]);
                binding.stamp_discovery_receipt(Duration::ZERO);
                sender
                    .try_send(DnsObservation {
                        question,
                        answer: Ok(DiscoveryAnswer::Reply(binding)),
                    })
                    .unwrap();
                for (family, address) in [
                    (RecordType::A, &original_v4[..]),
                    (RecordType::Aaaa, &original_v6[..]),
                ] {
                    let question = DnsQuestion::new(&origin.host, family).unwrap();
                    let mut reply = reply_from_answers_with_ttl(&question, &[address], 1);
                    reply.stamp_discovery_receipt(Duration::ZERO);
                    sender
                        .try_send(DnsObservation {
                            question,
                            answer: Ok(DiscoveryAnswer::Reply(reply)),
                        })
                        .unwrap();
                }

                let ((winner, authority), source) = Client::new()
                    .get_happy_eyeballs_with_io(
                        url,
                        &[],
                        MixedRefreshIo {
                            initial,
                            positive_family,
                            events: Shared::new(Events::default()),
                        },
                        &mut FixtureRoute,
                        BUDGET,
                        SocketRoute::Runtime,
                    )
                    .unwrap();
                assert_eq!(winner, SocketAddr::new(expected, 8443));
                assert_eq!(authority, Text::from("origin.example:8443"));
                assert_eq!(source, DirectAddressSource::AddressRecord);
            }
        }

        #[test]
        fn client_refreshes_both_families_while_one_refresh_is_pending() {
            check_independent_address_refresh(RecordType::Aaaa, None);
        }

        #[test]
        fn client_uses_a_fresh_address_after_another_family_reports_a_transient_error() {
            for positive_family in [RecordType::A, RecordType::Aaaa] {
                for error in [DnsError::DnsFailure(2), DnsError::Transport(HttpError::Io)] {
                    check_independent_address_refresh(positive_family, Some(error));
                }
            }
        }

        fn check_independent_address_refresh(
            positive_family: RecordType,
            other_error: Option<DnsError>,
        ) {
            use crate::dns::reply_from_answers_with_ttl;

            const BUDGET: Duration = Duration::from_millis(2500);
            const FRESH_V4: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 42);
            const FRESH_V6: Ipv6Addr = Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 0x42);

            #[derive(Default)]
            struct Events {
                a_refreshes: AtomicUsize,
                aaaa_refreshes: AtomicUsize,
                other_returned: AtomicBool,
                other_cancelled: AtomicBool,
                original_started: AtomicUsize,
                original_cancelled: AtomicUsize,
            }

            #[derive(Clone)]
            struct TwoFamilies {
                initial: Receiver<DnsObservation>,
                events: Shared<Events>,
                positive_family: RecordType,
                other_error: Option<DnsError>,
            }

            impl TwoFamilies {
                fn fresh_endpoint(&self) -> SocketAddr {
                    if self.positive_family == RecordType::A {
                        SocketAddr::new(FRESH_V4.into(), 8443)
                    } else {
                        SocketAddr::new(FRESH_V6.into(), 8443)
                    }
                }
            }

            impl RaceIo for TwoFamilies {
                type Established = SocketAddr;
                type Response = (SocketAddr, Text);

                fn discover(
                    &self,
                    _: &Url,
                    _: IoBudget,
                    _: &SocketRoute,
                ) -> Result<DnsDiscovery, DiscoveryError> {
                    Ok(DnsDiscovery::with_queued_answers_for_test(
                        self.initial.clone(),
                    ))
                }

                fn query(
                    &self,
                    question: &DnsQuestion,
                    budget: IoBudget,
                    _: &SocketRoute,
                ) -> Result<DnsReply, DnsError> {
                    assert_eq!(question.name(), &DnsName::parse("origin.example").unwrap());
                    assert_eq!(budget.duration(), BUDGET);
                    let family = question.record_type();
                    let (queries, other_queries) = match family {
                        RecordType::A => (&self.events.a_refreshes, &self.events.aaaa_refreshes),
                        RecordType::Aaaa => (&self.events.aaaa_refreshes, &self.events.a_refreshes),
                        RecordType::Https => panic!("the admitted HTTPS binding is unchanged"),
                    };
                    assert_eq!(queries.fetch_add(1, Ordering::AcqRel), 0);

                    if family != self.positive_family {
                        let error = if let Some(error) = self.other_error {
                            error
                        } else {
                            while budget.remaining_millis().is_some() {
                                sleep_millis(1);
                            }
                            self.events
                                .other_cancelled
                                .store(budget.elapsed() < budget.duration(), Ordering::Release);
                            DnsError::DiscoveryCancelled
                        };
                        self.events.other_returned.store(true, Ordering::Release);
                        return Err(error);
                    }

                    while other_queries.load(Ordering::Acquire) == 0
                        || (self.other_error.is_some()
                            && !self.events.other_returned.load(Ordering::Acquire))
                    {
                        if budget.remaining_millis().is_none() {
                            return Err(DnsError::DiscoveryCancelled);
                        }
                        sleep_millis(1);
                    }
                    assert!(!self.events.other_cancelled.load(Ordering::Acquire));
                    Ok(match family {
                        RecordType::A => reply_from_answers(question, &[&FRESH_V4.octets()]),
                        RecordType::Aaaa => reply_from_answers(question, &[&FRESH_V6.octets()]),
                        RecordType::Https => unreachable!(),
                    })
                }

                fn establish(
                    &self,
                    origin: &str,
                    candidate: Candidate,
                    budget: IoBudget,
                    _: impl FnOnce(),
                    _: &SocketRoute,
                ) -> Result<SocketAddr, HttpError> {
                    assert_eq!(origin, "origin.example");
                    assert_eq!(candidate.endpoint.port(), 8443);
                    assert_eq!(candidate.transport, DirectTransport::Tcp);
                    assert_eq!(candidate.address_source, DirectAddressSource::AddressRecord);
                    assert!(candidate.require_alpn);

                    assert_eq!(budget.duration(), BUDGET);
                    let fresh = self.fresh_endpoint();
                    if candidate.endpoint == fresh {
                        assert!(budget.elapsed() < BUDGET);
                        assert!(!self.events.other_cancelled.load(Ordering::Acquire));
                        return Ok(fresh);
                    }
                    match candidate.endpoint.ip() {
                        IpAddr::V4(ip) => assert_eq!(ip, Ipv4Addr::new(192, 0, 2, 41)),
                        IpAddr::V6(ip) => {
                            assert_eq!(ip, "2001:db8::41".parse::<Ipv6Addr>().unwrap())
                        }
                    }
                    assert!(self.events.original_started.fetch_add(1, Ordering::AcqRel) < 2);
                    while budget.remaining_millis().is_some() {
                        sleep_millis(1);
                    }
                    if budget.elapsed() < budget.duration() {
                        self.events
                            .original_cancelled
                            .fetch_add(1, Ordering::AcqRel);
                    }
                    Err(HttpError::Io)
                }

                fn detach(&self, _: &mut SocketAddr) -> Result<(), HttpError> {
                    Ok(())
                }

                fn dispatch_get(
                    &self,
                    _: &Client,
                    origin: &Url,
                    _: &[(&str, &str)],
                    endpoint: SocketAddr,
                ) -> Result<Self::Response, HttpError> {
                    assert!(self.events.other_returned.load(Ordering::Acquire));
                    assert_eq!(
                        self.events.other_cancelled.load(Ordering::Acquire),
                        self.other_error.is_none()
                    );
                    let originals = self.events.original_started.load(Ordering::Acquire);
                    assert!(originals > 0);
                    assert_eq!(
                        self.events.original_cancelled.load(Ordering::Acquire),
                        originals
                    );
                    Ok((endpoint, origin.authority()))
                }
            }

            let url = "https://origin.example:8443/";
            let origin = Url::parse(url).unwrap();
            let (sender, initial) = blocking_channel(3);
            let question = DnsQuestion::for_https_origin(&origin).unwrap();
            let mut service =
                reply_from_answers(&question, &[b"\0\x01\0\0\x01\0\x03\x02h2\0\x02\0\0"]);
            service.stamp_discovery_receipt(Duration::ZERO);
            sender
                .try_send(DnsObservation {
                    question,
                    answer: Ok(DiscoveryAnswer::Reply(service)),
                })
                .unwrap();
            let ipv6: Ipv6Addr = "2001:db8::41".parse().unwrap();
            let ipv6_bytes = ipv6.octets();
            for (family, addresses) in [
                (RecordType::A, &[&[192, 0, 2, 41][..]][..]),
                (RecordType::Aaaa, &[&ipv6_bytes[..]][..]),
            ] {
                let question = DnsQuestion::new(&origin.host, family).unwrap();
                let mut reply = reply_from_answers_with_ttl(&question, addresses, 1);
                reply.stamp_discovery_receipt(Duration::ZERO);
                sender
                    .try_send(DnsObservation {
                        question,
                        answer: Ok(DiscoveryAnswer::Reply(reply)),
                    })
                    .unwrap();
            }
            let events = Shared::new(Events::default());
            let ((winner, authority), source) = Client::new()
                .get_happy_eyeballs_with_io(
                    url,
                    &[],
                    TwoFamilies {
                        initial,
                        events: events.clone(),
                        positive_family,
                        other_error,
                    },
                    &mut FixtureRoute,
                    BUDGET,
                    SocketRoute::Runtime,
                )
                .unwrap();
            let expected = if positive_family == RecordType::A {
                SocketAddr::new(FRESH_V4.into(), 8443)
            } else {
                SocketAddr::new(FRESH_V6.into(), 8443)
            };
            assert_eq!(winner, expected);
            assert_eq!(authority, Text::from("origin.example:8443"));
            assert_eq!(source, DirectAddressSource::AddressRecord);
            assert_eq!(events.a_refreshes.load(Ordering::Acquire), 1);
            assert_eq!(events.aaaa_refreshes.load(Ordering::Acquire), 1);
        }

        #[test]
        fn client_refreshes_expired_addresses_without_replacing_an_in_flight_attempt() {
            use crate::dns::reply_from_answers_with_ttl;

            #[derive(Default)]
            struct RefreshState {
                edge_queries: AtomicUsize,
                started: AtomicUsize,
                retired_loser: AtomicBool,
            }

            #[derive(Clone)]
            struct RefreshIo {
                state: Shared<RefreshState>,
                old_wins: bool,
            }

            impl RaceIo for RefreshIo {
                type Established = SocketAddr;
                type Response = (SocketAddr, Text);

                fn discover(
                    &self,
                    origin: &Url,
                    budget: IoBudget,
                    sockets: &SocketRoute,
                ) -> Result<DnsDiscovery, DiscoveryError> {
                    let io = self.clone();
                    let sockets = sockets.clone();
                    DnsDiscovery::start_for_test(origin, budget.clone(), move |question| {
                        io.query(question, budget.clone(), &sockets)
                    })
                }

                fn query(
                    &self,
                    question: &DnsQuestion,
                    _: IoBudget,
                    _: &SocketRoute,
                ) -> Result<DnsReply, DnsError> {
                    if question.record_type() == RecordType::Https {
                        return Ok(reply_from_answers(
                            question,
                            &[b"\0\x01\x04edge\x07example\0\0\x01\0\x03\x02h2\0\x02\0\0\0\x03\0\x02\x24\xe4"],
                        ));
                    }
                    if question.name() == &DnsName::parse("edge.example").unwrap()
                        && question.record_type() == RecordType::Aaaa
                    {
                        let current = self.state.edge_queries.fetch_add(1, Ordering::AcqRel);
                        let old: Ipv6Addr = "2001:db8::41".parse().unwrap();
                        if current == 0 {
                            return Ok(reply_from_answers_with_ttl(question, &[&old.octets()], 1));
                        }
                        assert_eq!(current, 1, "one bounded AAAA refresh per race");
                        let fresh: Ipv6Addr = "2001:db8::42".parse().unwrap();
                        return Ok(reply_from_answers(question, &[&old.octets(), &fresh.octets()]));
                    }
                    Ok(reply_from_answers(question, &[]))
                }

                fn establish(
                    &self,
                    origin: &str,
                    candidate: Candidate,
                    budget: IoBudget,
                    _: impl FnOnce(),
                    _: &SocketRoute,
                ) -> Result<SocketAddr, HttpError> {
                    let old: SocketAddr = "[2001:db8::41]:9444".parse().unwrap();
                    let fresh: SocketAddr = "[2001:db8::42]:9444".parse().unwrap();
                    assert_eq!(origin, "origin.example");
                    assert!(candidate.require_alpn);
                    assert_eq!(candidate.transport, DirectTransport::Tcp);
                    assert_eq!(candidate.address_source, DirectAddressSource::AddressRecord);
                    let started = self.state.started.fetch_add(1, Ordering::AcqRel);
                    assert_eq!(candidate.endpoint, if started == 0 { old } else { fresh });

                    if self.old_wins && started == 0 {
                        while self.state.started.load(Ordering::Acquire) != 2 {
                            if budget.remaining_millis().is_none() {
                                return Err(HttpError::Io);
                            }
                            sleep_millis(1);
                        }
                        assert!(budget.elapsed() >= candidate.address_expires.unwrap());
                        return Ok(old);
                    }
                    if !self.old_wins && started == 1 {
                        return Ok(fresh);
                    }

                    while budget.remaining_millis().is_some() {
                        sleep_millis(1);
                    }
                    self.state.retired_loser.store(
                        budget.elapsed() < budget.duration(),
                        Ordering::Release,
                    );
                    Err(HttpError::Io)
                }

                fn detach(&self, _: &mut SocketAddr) -> Result<(), HttpError> {
                    Ok(())
                }

                fn dispatch_get(
                    &self,
                    _: &Client,
                    origin: &Url,
                    _: &[(&str, &str)],
                    endpoint: SocketAddr,
                ) -> Result<Self::Response, HttpError> {
                    assert!(self.state.retired_loser.load(Ordering::Acquire));
                    Ok((endpoint, origin.authority()))
                }
            }

            for old_wins in [false, true] {
                let state = Shared::new(RefreshState::default());
                let ((winner, authority), source) = Client::new()
                    .get_happy_eyeballs_with_io(
                        "https://origin.example:8443/",
                        &[],
                        RefreshIo { state: state.clone(), old_wins },
                        &mut FixtureRoute,
                        Duration::from_secs(10),
                        SocketRoute::Runtime,
                    )
                    .expect("an expired RRset can be refreshed while its first endpoint is in flight");
                let expected: SocketAddr = if old_wins {
                    "[2001:db8::41]:9444"
                } else {
                    "[2001:db8::42]:9444"
                }
                .parse()
                .unwrap();
                assert_eq!(winner, expected);
                assert_eq!(authority, Text::from("origin.example:8443"));
                assert_eq!(source, DirectAddressSource::AddressRecord);
                assert_eq!(state.edge_queries.load(Ordering::Acquire), 2);
                assert_eq!(state.started.load(Ordering::Acquire), 2);
            }
        }

        #[test]
        fn client_starts_backup_at_the_cutoff_and_uses_the_later_preferred_family() {
            use mrml_runtime::SpinMutex;

            struct SplitState {
                backup_received: SpinMutex<Option<Duration>>,
                backup_failed: AtomicBool,
                attempts: SpinMutex<Vector<SocketAddr>>,
            }

            #[derive(Clone)]
            struct SplitIo(Shared<SplitState>);

            impl RaceIo for SplitIo {
                type Established = SocketAddr;
                type Response = (SocketAddr, Text);

                fn discover(
                    &self,
                    origin: &Url,
                    budget: IoBudget,
                    sockets: &SocketRoute,
                ) -> Result<DnsDiscovery, DiscoveryError> {
                    let io = self.clone();
                    let sockets = sockets.clone();
                    DnsDiscovery::start_for_test(origin, budget.clone(), move |question| {
                        io.query(question, budget.clone(), &sockets)
                    })
                }

                fn query(
                    &self,
                    question: &DnsQuestion,
                    budget: IoBudget,
                    _: &SocketRoute,
                ) -> Result<DnsReply, DnsError> {
                    let kind = question.record_type();
                    if kind == RecordType::Https {
                        return Ok(reply_from_answers(
                            question,
                            &[
                                b"\0\x02\0\0\x03\0\x02\x24\xe3",
                                b"\0\x01\x07primary\x07example\0\0\x03\0\x02\x24\xe4",
                            ],
                        ));
                    }
                    if question.name() == &DnsName::parse("origin.example").unwrap()
                        && kind == RecordType::A
                    {
                        let reply = reply_from_answers(question, &[&[192, 0, 2, 42]]);
                        *self.0.backup_received.lock() = Some(budget.elapsed());
                        return Ok(reply);
                    }
                    if question.name() == &DnsName::parse("primary.example").unwrap()
                        && kind == RecordType::Aaaa
                    {
                        while !self.0.backup_failed.load(Ordering::Acquire) {
                            if budget.remaining_millis().is_none() {
                                return Err(DnsError::DiscoveryCancelled);
                            }
                            sleep_millis(1);
                        }
                        let ip: Ipv6Addr = "2001:db8::41".parse().unwrap();
                        return Ok(reply_from_answers(question, &[&ip.octets()]));
                    }
                    Ok(reply_from_answers(question, &[]))
                }

                fn establish(
                    &self,
                    origin: &str,
                    candidate: Candidate,
                    budget: IoBudget,
                    _: impl FnOnce(),
                    _: &SocketRoute,
                ) -> Result<SocketAddr, HttpError> {
                    assert_eq!(origin, "origin.example");
                    assert_eq!(candidate.transport, DirectTransport::Tcp);
                    self.0.attempts.lock().push(candidate.endpoint);
                    if candidate.endpoint.is_ipv4() {
                        let received = self.0.backup_received.lock().unwrap();
                        assert!(budget.elapsed() >= received + RESOLUTION_DELAY);
                        self.0.backup_failed.store(true, Ordering::Release);
                        return Err(HttpError::Io);
                    }
                    Ok(candidate.endpoint)
                }

                fn detach(&self, _: &mut SocketAddr) -> Result<(), HttpError> {
                    Ok(())
                }

                fn dispatch_get(
                    &self,
                    _: &Client,
                    origin: &Url,
                    _: &[(&str, &str)],
                    winner: SocketAddr,
                ) -> Result<Self::Response, HttpError> {
                    Ok((winner, origin.authority()))
                }
            }

            let state = Shared::new(SplitState {
                backup_received: SpinMutex::new(None),
                backup_failed: AtomicBool::new(false),
                attempts: SpinMutex::new(Vector::new()),
            });
            let ((winner, authority), source) = Client::new()
                .get_happy_eyeballs_with_io(
                    // The original endpoint and the backup service share their
                    // port, so they represent a single logical fallback.
                    "https://origin.example:9443/",
                    &[],
                    SplitIo(state.clone()),
                    &mut FixtureRoute,
                    Duration::from_secs(10),
                    SocketRoute::Runtime,
                )
                .unwrap();
            let preferred: SocketAddr = "[2001:db8::41]:9444".parse().unwrap();
            assert_eq!(
                &state.attempts.lock()[..],
                &[SocketAddr::from(([192, 0, 2, 42], 9443)), preferred]
            );
            assert_eq!(winner, preferred);
            assert_eq!(authority, Text::from("origin.example:9443"));
            assert_eq!(source, DirectAddressSource::AddressRecord);
        }

        #[test]
        fn alternate_family_arriving_during_route_check_gets_the_next_attempt() {
            use mrml_runtime::SpinMutex;

            #[derive(Clone)]
            struct OrderedIo {
                answers: Receiver<DnsObservation>,
                attempts: Shared<SpinMutex<Vector<SocketAddr>>>,
            }

            impl RaceIo for OrderedIo {
                type Established = SocketAddr;
                type Response = (SocketAddr, Text);

                fn discover(
                    &self,
                    _: &Url,
                    _: IoBudget,
                    _: &SocketRoute,
                ) -> Result<DnsDiscovery, DiscoveryError> {
                    Ok(DnsDiscovery::with_queued_answers_for_test(self.answers.clone()))
                }

                fn query(
                    &self,
                    _: &DnsQuestion,
                    _: IoBudget,
                    _: &SocketRoute,
                ) -> Result<DnsReply, DnsError> {
                    panic!("the implicit service uses the original DNS questions")
                }

                fn establish(
                    &self,
                    origin: &str,
                    candidate: Candidate,
                    _: IoBudget,
                    _: impl FnOnce(),
                    _: &SocketRoute,
                ) -> Result<SocketAddr, HttpError> {
                    assert_eq!(origin, "origin.example");
                    assert_eq!(candidate.transport, DirectTransport::Tcp);
                    let mut attempts = self.attempts.lock();
                    attempts.push(candidate.endpoint);
                    if attempts.len() < 3 {
                        return Err(HttpError::Io);
                    }
                    Ok(candidate.endpoint)
                }

                fn detach(&self, _: &mut SocketAddr) -> Result<(), HttpError> {
                    Ok(())
                }

                fn dispatch_get(
                    &self,
                    _: &Client,
                    origin: &Url,
                    _: &[(&str, &str)],
                    endpoint: SocketAddr,
                ) -> Result<Self::Response, HttpError> {
                    Ok((endpoint, origin.authority()))
                }
            }

            struct LateAnswerRoute {
                prefer_ipv6: bool,
                second_same_family: SocketAddr,
                sender: Sender<DnsObservation>,
                late: Option<DnsObservation>,
            }

            impl DirectRoutePolicy for LateAnswerRoute {
                fn network_is_current(&mut self) -> bool {
                    true
                }

                fn permits_endpoint(
                    &mut self,
                    _: &Url,
                    candidate: SocketAddr,
                    _: DirectTransport,
                ) -> bool {
                    if candidate == self.second_same_family
                        && let Some(observation) = self.late.take()
                    {
                        self.sender.try_send(observation).unwrap();
                    }
                    true
                }

                fn prefer_ipv6(&self) -> bool {
                    self.prefer_ipv6
                }

                fn ipv4_route_available(&self, _: Ipv4Addr) -> bool {
                    true
                }

                fn nat64_prefix(&self) -> Option<Nat64Prefix> {
                    None
                }
            }

            fn observed(question: DnsQuestion, records: &[&[u8]]) -> DnsObservation {
                let mut reply = reply_from_answers(&question, records);
                reply.stamp_discovery_receipt(Duration::ZERO);
                DnsObservation { question, answer: Ok(DiscoveryAnswer::Reply(reply)) }
            }

            let url = "https://origin.example:8443/";
            let origin = Url::parse(url).unwrap();
            let v4 = Ipv4Addr::new(192, 0, 2, 41);
            let other_v4 = Ipv4Addr::new(192, 0, 2, 42);
            let v6: Ipv6Addr = "2001:db8::41".parse().unwrap();
            let other_v6: Ipv6Addr = "2001:db8::42".parse().unwrap();
            for prefer_ipv6 in [true, false] {
                let a = DnsQuestion::new(&origin.host, RecordType::A).unwrap();
                let aaaa = DnsQuestion::new(&origin.host, RecordType::Aaaa).unwrap();
                let (initial, late, endpoints) = if prefer_ipv6 {
                    (
                        observed(aaaa, &[&v6.octets(), &other_v6.octets()]),
                        observed(a, &[&v4.octets()]),
                        [IpAddr::V6(v6), v4.into(), other_v6.into()],
                    )
                } else {
                    (
                        observed(a, &[&v4.octets(), &other_v4.octets()]),
                        observed(aaaa, &[&v6.octets()]),
                        [IpAddr::V4(v4), v6.into(), other_v4.into()],
                    )
                };
                let expected = endpoints.map(|ip| SocketAddr::new(ip, 9443));
                let (sender, answers) = blocking_channel(3);
                let https = DnsQuestion::for_https_origin(&origin).unwrap();
                sender
                    .try_send(observed(https, &[b"\0\x01\0\0\x03\0\x02\x24\xe3"]))
                    .unwrap();
                sender.try_send(initial).unwrap();
                let attempts = Shared::new(SpinMutex::new(Vector::new()));
                let mut route = LateAnswerRoute {
                    prefer_ipv6,
                    second_same_family: expected[2],
                    sender,
                    late: Some(late),
                };
                let ((winner, authority), source) = Client::new()
                    .get_happy_eyeballs_with_io(
                        url,
                        &[],
                        OrderedIo { answers, attempts: attempts.clone() },
                        &mut route,
                        Duration::from_secs(10),
                        SocketRoute::Runtime,
                    )
                    .unwrap();
                assert!(route.late.is_none());
                assert_eq!(
                    &attempts.lock()[..], &expected,
                    "the queued alternate-family answer should take the next attempt"
                );
                assert_eq!(winner, expected[2]);
                assert_eq!(authority, Text::from("origin.example:8443"));
                assert_eq!(source, DirectAddressSource::AddressRecord);
            }
        }


        #[test]
        fn client_keeps_protected_dns_and_ech_refusals() {
            for (scenario, expected) in [
                (Scenario::ProtectedError, HappyEyeballsError::Discovery),
                (Scenario::Ech, HappyEyeballsError::UnsupportedService),
            ] {
                let events = Shared::new(Events::default());
                assert_eq!(run(scenario, events.clone()).err(), Some(expected));
                assert_eq!(events.attempts.load(Ordering::Relaxed), 0);
                assert_eq!(events.dispatches.load(Ordering::Relaxed), 0);
            }
        }
    }


    #[test]
    fn winner_joins_pending_discovery_and_discards_a_later_success() {
        use crate::dns::{DnsDiscoveryStatus, reply_from_answers};
        use core::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

        struct Completion(Shared<AtomicUsize>);

        impl Drop for Completion {
            fn drop(&mut self) {
                self.0.fetch_add(1, Ordering::Relaxed);
            }
        }

        let origin = Url::parse("https://origin.example/").unwrap();
        let lookup = DnsQuestion::for_https_origin(&origin).unwrap();
        let budget = IoBudget::new(Duration::from_secs(30));
        let (aaaa_started, wait_for_aaaa) = blocking_channel(1);
        let (resume_aaaa, aaaa_gate) = blocking_channel(1);
        let aaaa_finished = Shared::new(AtomicBool::new(false));
        let callback_finished = aaaa_finished.clone();
        let mut discovery =
            DnsDiscovery::start_for_test(&origin, budget.clone(), move |question| {
                Ok(match question.record_type() {
                    RecordType::A => {
                        reply_from_answers(question, &[&[192, 0, 2, 41], &[192, 0, 2, 42]])
                    }
                    RecordType::Aaaa => {
                        aaaa_started.try_send(()).unwrap();
                        aaaa_gate.recv().unwrap();
                        let ip: Ipv6Addr = "2001:db8::41".parse().unwrap();
                        let reply = reply_from_answers(question, &[&ip.octets()]);
                        callback_finished.store(true, Ordering::Relaxed);
                        reply
                    }
                    RecordType::Https => reply_from_answers(question, &[]),
                })
            })
            .unwrap();

        wait_for_aaaa.recv().unwrap();
        let mut plan = Plan::new(lookup.name().clone(), false, None).unwrap();
        let now = Duration::from_millis(8);
        for _ in 0..2 {
            let DnsObservation { question, answer } = discovery.next_answer().unwrap().unwrap();
            let DiscoveryAnswer::Reply(reply) = answer.unwrap() else {
                panic!("expected a normal discovery reply");
            };
            if question.record_type() == RecordType::Https {
                plan.https_answer(&origin, &lookup, &question, &reply, now, |_| Ok(0))
                    .unwrap();
            } else {
                assert_eq!(question.record_type(), RecordType::A);
                plan.addresses(0, RecordType::A, Ok(reply), now).unwrap();
            }
        }
        assert!(matches!(discovery.poll_answer(), Ok(DnsDiscoveryPoll::Pending)));
        let first = plan.next(now, |_| None, |_| true).unwrap();
        plan.examine(first).unwrap();
        plan.record_start(first, 1);
        let second = plan.next(now, |_| None, |_| true).unwrap();
        plan.examine(second).unwrap();
        plan.record_start(second, 1);

        let winner_drops = Shared::new(AtomicUsize::new(0));
        let loser_drops = Shared::new(AtomicUsize::new(0));
        let winner = Completion(winner_drops.clone());
        let loser = Completion(loser_drops.clone());
        let (attempt_tx, attempts) = blocking_channel(2);
        let first_tx = attempt_tx.clone();
        let first_worker = spawn_joinable(move || {
            first_tx.try_send(AttemptEvent::Finished(0, first, Ok(winner))).unwrap();
        })
        .unwrap_or_else(|_| panic!("fixture first worker starts"));
        let second_tx = attempt_tx.clone();
        let (release_loser, wait_for_winner) = blocking_channel(1);
        let second_worker = spawn_joinable(move || {
            wait_for_winner.recv().unwrap();
            second_tx.try_send(AttemptEvent::Finished(1, second, Ok(loser))).unwrap();
            resume_aaaa.try_send(()).unwrap();
        })
        .unwrap_or_else(|_| panic!("fixture second worker starts"));

        let mut workers = Workers {
            budget: budget.clone(),
            jobs: [const { None }; MAX_ACTIVE],
            address_jobs: Vector::new(),
            active: 2,
        };
        workers.jobs[0] = Some((0, first_worker));
        workers.jobs[1] = Some((1, second_worker));

        let AttemptEvent::Finished(serial, selected, Ok(winner)) = attempts.recv().unwrap() else {
            panic!("expected the established first attempt");
        };
        workers.join_attempt(serial).unwrap();
        assert_eq!(serial, 0);
        assert_eq!(selected.endpoint, first.endpoint);
        assert!(!aaaa_finished.load(Ordering::Relaxed));
        assert!(matches!(attempts.try_recv(), Err(mrml_runtime::TryRecvError::Empty)));

        // The second attempt can now finish normally. It cannot re-enter
        // selection because the production winner path owns the receiver.
        release_loser.try_send(()).unwrap();
        workers.retire_after_winner(&mut discovery, attempt_tx, attempts).unwrap();

        assert_eq!(discovery.status(), DnsDiscoveryStatus::StopRequested);
        assert!(aaaa_finished.load(Ordering::Relaxed));
        assert!(budget.remaining_millis().is_none());
        assert!(workers.jobs.iter().all(Option::is_none));
        assert_eq!(loser_drops.load(Ordering::Relaxed), 1);
        assert_eq!(winner_drops.load(Ordering::Relaxed), 0);
        drop(winner);
        assert_eq!(winner_drops.load(Ordering::Relaxed), 1);
    }

    #[test]
    fn non_opt_in_requests_keep_their_preconnection_errors() {
        let client = Client::new();
        assert!(matches!(
            client.get("http://origin.example/", &[]),
            Err(HttpError::UnsupportedScheme)
        ));
        let wrong_port = SocketAddr::from(([192, 0, 2, 41], 443));
        assert!(matches!(
            client.get_endpoint("https://origin.example:8443/", wrong_port, &[]),
            Err(HttpError::InvalidUrl)
        ));
    }

    #[test]
    fn a_superseded_service_hint_does_not_shorten_the_resolution_delay() {
        use crate::dns::reply_from_answers;

        let origin = Url::parse("https://origin.example:8443/").unwrap();
        let origin_name = DnsName::parse(&origin.host).unwrap();
        let lookup = DnsQuestion::for_https_origin(&origin).unwrap();
        let edge = DnsName::parse("edge.example").unwrap();
        let hint_at = Duration::from_millis(1);
        let a_received = Duration::from_millis(30);
        let aaaa_received = Duration::from_millis(45);
        let ipv4 = Ipv4Addr::new(192, 0, 2, 42);
        let ipv6: Ipv6Addr = "2001:db8::42".parse().unwrap();

        for (empty_at, https_first, hint_eligible) in [
            (0, false, false),
            (0, true, false),
            (1, true, false),
            (2, false, true),
        ] {
            let mut plan = Plan::new(origin_name.clone(), true, None).unwrap();
            let origin_a = DnsQuestion::at_name(origin_name.clone(), RecordType::A);
            let mut empty_a = reply_from_answers(&origin_a, &[]);
            empty_a.stamp_discovery_receipt(Duration::from_millis(empty_at));

            // The first ServiceMode record reuses the origin's A/AAAA queries.
            // Only the second record has a viable address once A is empty.
            let mut https = reply_from_answers(
                &lookup,
                &[
                    b"\0\x01\0\0\x04\0\x04\xc0\0\x02\x29",
                    b"\0\x02\x04edge\x07example\0\0\x03\0\x02\x24\xe3",
                ],
            );
            https.stamp_discovery_receipt(hint_at);
            let drained_at = Duration::from_millis(5);
            let apply_https = |plan: &mut Plan| {
                plan.https_answer(&origin, &lookup, &lookup, &https, drained_at, |_| {
                    panic!("distinct priorities need no shuffle")
                })
                .unwrap();
            };
            if https_first {
                apply_https(&mut plan);
            }
            plan.addresses(0, RecordType::A, Ok(empty_a), drained_at)
                .unwrap();
            if !https_first {
                apply_https(&mut plan);
            }

            let target = plan
                .targets
                .iter()
                .position(|target| target.name == edge)
                .unwrap();
            let question = DnsQuestion::at_name(edge.clone(), RecordType::A);
            let mut a = reply_from_answers(&question, &[&ipv4.octets()]);
            a.stamp_discovery_receipt(a_received);
            plan.addresses(target, RecordType::A, Ok(a), a_received)
                .unwrap();

            let early = plan.next(a_received, |_| None, |_| true);
            if hint_eligible {
                assert_eq!(early.unwrap().endpoint, SocketAddr::new(ipv4.into(), 9443));
            } else {
                assert_eq!(early, None, "the first eligible receipt is the backup A");
                assert!(
                    plan.next(a_received + RESOLUTION_DELAY, |_| None, |_| true)
                        .is_some_and(
                            |candidate| candidate.endpoint == SocketAddr::new(ipv4.into(), 9443)
                        )
                );
            }

            let origin_aaaa = DnsQuestion::at_name(origin_name.clone(), RecordType::Aaaa);
            let empty_aaaa = reply_from_answers(&origin_aaaa, &[]);
            plan.addresses(0, RecordType::Aaaa, Ok(empty_aaaa), aaaa_received)
                .unwrap();
            let question = DnsQuestion::at_name(edge.clone(), RecordType::Aaaa);
            let aaaa = reply_from_answers(&question, &[&ipv6.octets()]);
            plan.addresses(target, RecordType::Aaaa, Ok(aaaa), aaaa_received)
                .unwrap();
            let ready = plan.next(aaaa_received, |_| None, |_| true).unwrap();
            assert_eq!(ready.endpoint, SocketAddr::new(ipv6.into(), 9443));
            assert_eq!(ready.address_source, DirectAddressSource::AddressRecord);
        }
    }

    #[test]
    fn late_ipv4_answer_interleaves_with_remaining_https_service_hints() {
        use crate::dns::reply_from_answers;

        let origin = Url::parse("https://origin.example/").unwrap();
        let lookup = DnsQuestion::for_https_origin(&origin).unwrap();
        let edge = DnsName::parse("edge.example").unwrap();
        let first_ipv6: Ipv6Addr = "2001:db8::21".parse().unwrap();
        let second_ipv6: Ipv6Addr = "2001:db8::22".parse().unwrap();
        let other_ipv6: Ipv6Addr = "2001:db8::11".parse().unwrap();
        let ipv4 = Ipv4Addr::new(192, 0, 2, 20);

        // Equal-priority records with IPv6 hints for different targets.
        let mut origin_service = Vector::new();
        origin_service
            .try_extend_from_slice(b"\0\x01\0\0\x06\0\x10")
            .unwrap();
        origin_service.try_extend_from_slice(&other_ipv6.octets()).unwrap();
        let mut edge_service = Vector::new();
        edge_service
            .try_extend_from_slice(b"\0\x01\x04edge\x07example\0\0\x06\0\x20")
            .unwrap();
        for address in [first_ipv6, second_ipv6] {
            edge_service.try_extend_from_slice(&address.octets()).unwrap();
        }
        let mut reply = reply_from_answers(&lookup, &[&origin_service[..], &edge_service[..]]);
        reply.stamp_discovery_receipt(Duration::ZERO);
        let mut plan = Plan::new(lookup.name().clone(), true, None).unwrap();
        plan.https_answer(&origin, &lookup, &lookup, &reply, Duration::ZERO, |count| {
            assert_eq!(count, 2);
            Ok(1)
        })
        .unwrap();

        let first = plan.next(Duration::ZERO, |_| None, |_| true).unwrap();
        assert_eq!(first.endpoint, SocketAddr::new(first_ipv6.into(), 443));
        let target = plan.services[first.service].target;
        assert_eq!(plan.targets[target].name, edge);
        plan.examine(first).unwrap();
        plan.record_start(first, 0);
        let pending = plan.next(Duration::from_millis(9), |_| None, |_| true).unwrap();
        assert_eq!(pending.endpoint, SocketAddr::new(second_ipv6.into(), 443));

        let at = Duration::from_millis(10);
        let question = DnsQuestion::at_name(edge, RecordType::A);
        let mut reply = reply_from_answers(&question, &[&ipv4.octets()]);
        reply.stamp_discovery_receipt(at);
        plan.addresses(target, question.record_type(), Ok(reply), at).unwrap();
        let next = plan.next(at, |_| None, |_| true).unwrap();
        assert_eq!(next.service, first.service);
        assert_eq!(next.endpoint, SocketAddr::new(ipv4.into(), 443));
        plan.examine(next).unwrap();
        plan.record_start(next, 1);
        assert_eq!(plan.next(at, |_| None, |_| true), Some(pending));
    }

    #[test]
    fn implicit_service_target_reuses_origin_addresses_on_a_nondefault_port() {
        use crate::dns::reply_from_answers;

        let origin = Url::parse("https://origin.example:8443/").unwrap();
        let origin_name = DnsName::parse(&origin.host).unwrap();
        let lookup = DnsQuestion::for_https_origin(&origin).unwrap();
        assert_ne!(lookup.name(), &origin_name);
        let mut plan = Plan::new(origin_name.clone(), false, None).unwrap();

        let ipv4 = Ipv4Addr::new(192, 0, 2, 42);
        let address = DnsQuestion::at_name(origin_name, RecordType::A);
        let reply = reply_from_answers(&address, &[&ipv4.octets()]);
        plan.addresses(0, address.record_type(), Ok(reply), Duration::ZERO)
            .unwrap();
        let now = Duration::from_millis(5);
        assert!(plan.next(now, |_| None, |_| true).is_none());

        // Priority 1, root target, and a port different from the URL's port.
        let reply = reply_from_answers(&lookup, &[b"\0\x01\0\0\x03\0\x02\x24\xe3"]);
        assert_eq!(reply.canonical_name(), lookup.name());
        plan.https_answer(&origin, &lookup, &lookup, &reply, now, |_| {
            panic!("one service needs no shuffle")
        })
        .unwrap();

        assert_eq!(plan.targets.len(), 1);
        let candidate = plan.next(now, |_| None, |_| true).unwrap();
        assert_eq!(plan.services[candidate.service].priority, 1);
        assert_eq!(candidate.endpoint, SocketAddr::new(ipv4.into(), 9443));
        assert_eq!(origin.authority(), Text::from("origin.example:8443"));
    }

    #[test]
    fn implicit_service_target_uses_late_origin_aaaa_on_the_advertised_port() {
        use crate::dns::reply_from_answers;

        let origin = Url::parse("https://origin.example:8443/").unwrap();
        let origin_name = DnsName::parse(&origin.host).unwrap();
        let lookup = DnsQuestion::for_https_origin(&origin).unwrap();
        let mut plan = Plan::new(origin_name.clone(), true, None).unwrap();

        // Priority 1, implicit target, advertised port 9443, no address hints.
        let mut service = reply_from_answers(&lookup, &[b"\0\x01\0\0\x03\0\x02\x24\xe3"]);
        service.stamp_discovery_receipt(Duration::ZERO);
        plan.https_answer(&origin, &lookup, &lookup, &service, Duration::ZERO, |_| {
            panic!("one service needs no shuffle")
        })
        .unwrap();
        assert!(plan.next(Duration::ZERO, |_| None, |_| true).is_none());

        let received = Duration::from_millis(8);
        let ipv6: Ipv6Addr = "2001:db8::42".parse().unwrap();
        let question = DnsQuestion::at_name(origin_name, RecordType::Aaaa);
        let mut address = reply_from_answers(&question, &[&ipv6.octets()]);
        address.stamp_discovery_receipt(received);
        plan.addresses(0, question.record_type(), Ok(address), received)
            .unwrap();

        let candidate = plan.next(received, |_| None, |_| true).unwrap();
        let service = &plan.services[candidate.service];
        assert_eq!(plan.targets.len(), 1);
        assert_eq!(&plan.targets[service.target].name, question.name());
        assert_eq!(service.priority, 1);
        assert_eq!(candidate.endpoint, SocketAddr::new(ipv6.into(), 9443));
        assert_eq!(origin.authority(), Text::from("origin.example:8443"));
    }

    #[test]
    fn implicit_https_alias_uses_the_prefixed_canonical_owner() {
        use crate::dns::{reply_from_answers, reply_from_cname_and_answer};

        let origin = Url::parse("https://origin.example:8443/").unwrap();
        let origin_name = DnsName::parse(&origin.host).unwrap();
        let lookup = DnsQuestion::for_https_origin(&origin).unwrap();
        // The final question is the AliasMode target, with its labels as published.
        let alias = DnsQuestion::new("_7443._https.alias.example", RecordType::Https).unwrap();
        let canonical = DnsName::parse("_8444._https.edge.example").unwrap();
        let reply = reply_from_cname_and_answer(
            &alias,
            &canonical,
            b"\0\x01\0\0\x03\0\x02\x24\xe3",
        );
        assert_eq!(reply.canonical_name(), &canonical);

        let mut plan = Plan::new(origin_name, true, None).unwrap();
        plan.https_answer(&origin, &lookup, &alias, &reply, Duration::ZERO, |_| {
            panic!("one service needs no shuffle")
        })
        .unwrap();
        assert_eq!(plan.targets.len(), 2);
        assert_eq!(plan.targets[1].name, canonical);
        assert!(plan.next(Duration::ZERO, |_| None, |_| true).is_none());

        let address = DnsQuestion::at_name(canonical, RecordType::Aaaa);
        let ip: Ipv6Addr = "2001:db8::42".parse().unwrap();
        let reply = reply_from_answers(&address, &[&ip.octets()]);
        let received = Duration::from_millis(8);
        plan.addresses(1, address.record_type(), Ok(reply), received).unwrap();
        let selected = plan.next(received, |_| None, |_| true).unwrap();
        let service = &plan.services[selected.service];
        assert_eq!(service.target, 1);
        assert_eq!(service.priority, 1);
        assert_eq!(selected.endpoint, SocketAddr::new(ip.into(), 9443));
        assert_eq!(origin.authority(), Text::from("origin.example:8443"));
    }

    #[test]
    fn unsupported_alpn_on_distinct_service_keeps_the_origin_fallback() {
        use crate::dns::reply_from_answers;

        let origin = Url::parse("https://origin.example:8443/").unwrap();
        let origin_name = DnsName::parse(&origin.host).unwrap();
        let https = DnsQuestion::for_https_origin(&origin).unwrap();
        let mut plan = Plan::new(origin_name.clone(), false, None).unwrap();

        let origin_ip = Ipv4Addr::new(192, 0, 2, 42);
        let question = DnsQuestion::at_name(origin_name, RecordType::A);
        let reply = reply_from_answers(&question, &[&origin_ip.octets()]);
        plan.addresses(0, question.record_type(), Ok(reply), Duration::ZERO)
            .unwrap();
        assert!(plan.next(Duration::ZERO, |_| None, |_| true).is_none());

        // alt.example advertises an unsupported ALPN, no-default-alpn,
        // port 9443, and an IPv4 hint of 198.51.100.19.
        let reply = reply_from_answers(
            &https,
            &[b"\0\x01\x03alt\x07example\0\0\x01\0\x05\x04h3-x\
               \0\x02\0\0\0\x03\0\x02\x24\xe3\0\x04\0\x04\xc6\x33\x64\x13"],
        );
        let received = Duration::from_millis(5);
        plan.https_answer(&origin, &https, &https, &reply, received, |_| {
            panic!("there is no service group to shuffle")
        })
        .unwrap();

        assert_eq!(plan.targets.len(), 1);
        assert_eq!(plan.services.len(), 1);
        let candidate = plan.next(received, |_| None, |_| true).unwrap();
        assert_eq!(candidate.endpoint, SocketAddr::new(origin_ip.into(), 8443));
        assert_eq!(candidate.transport, DirectTransport::Tcp);
        assert_eq!(origin.authority(), Text::from("origin.example:8443"));
    }

    #[test]
    fn empty_preferred_family_reply_releases_ipv4_before_resolution_delay() {
        use crate::dns::reply_from_answers;

        let origin = Url::parse("https://origin.example/").unwrap();
        let lookup = DnsQuestion::for_https_origin(&origin).unwrap();
        let reply = reply_from_answers(&lookup, &[b"\0\x01\0"]);
        let mut plan = Plan::new(lookup.name().clone(), true, None).unwrap();
        plan.https_answer(&origin, &lookup, &lookup, &reply, Duration::ZERO, |_| {
            panic!("one service needs no shuffle")
        })
        .unwrap();

        let ipv4 = Ipv4Addr::new(192, 0, 2, 30);
        let a = DnsQuestion::at_name(lookup.name().clone(), RecordType::A);
        let reply = reply_from_answers(&a, &[&ipv4.octets()]);
        plan.addresses(0, a.record_type(), Ok(reply), Duration::from_millis(1))
            .unwrap();
        let before_delay = Duration::from_millis(5);
        assert!(plan.next(before_delay, |_| None, |_| true).is_none());

        let aaaa = DnsQuestion::at_name(lookup.name().clone(), RecordType::Aaaa);
        let reply = reply_from_answers(&aaaa, &[]);
        assert!(!reply.is_nxdomain());
        assert_eq!(reply.records().count(), 0);
        plan.addresses(0, aaaa.record_type(), Ok(reply), before_delay)
            .unwrap();
        let next = plan.next(before_delay, |_| None, |_| true).unwrap();
        assert_eq!(plan.services[next.service].priority, 1);
        assert_eq!(next.endpoint, SocketAddr::new(ipv4.into(), 443));
    }

    #[test]
    fn empty_preferred_family_reply_makes_the_higher_service_ready() {
        use crate::dns::reply_from_answers;

        let origin = Url::parse("https://origin.example/").unwrap();
        let lookup = DnsQuestion::for_https_origin(&origin).unwrap();
        let mut reply = reply_from_answers(
            &lookup,
            &[
                b"\0\x02\x06backup\x07example\0",
                b"\0\x01\x07primary\x07example\0",
            ],
        );
        reply.stamp_discovery_receipt(Duration::ZERO);
        let mut plan = Plan::new(lookup.name().clone(), true, None).unwrap();
        plan.https_answer(&origin, &lookup, &lookup, &reply, Duration::ZERO, |_| {
            panic!("distinct service priorities need no shuffle")
        })
        .unwrap();

        let backup_name = DnsName::parse("backup.example").unwrap();
        let primary_name = DnsName::parse("primary.example").unwrap();
        let backup = plan.targets.iter().position(|target| target.name == backup_name).unwrap();
        let primary = plan.targets.iter().position(|target| target.name == primary_name).unwrap();
        let ipv6: Ipv6Addr = "2001:db8::22".parse().unwrap();
        let ipv4 = Ipv4Addr::new(192, 0, 2, 31);

        let first = Duration::from_millis(1);
        let question = DnsQuestion::at_name(backup_name, RecordType::Aaaa);
        let mut reply = reply_from_answers(&question, &[&ipv6.octets()]);
        reply.stamp_discovery_receipt(first);
        plan.addresses(backup, question.record_type(), Ok(reply), first).unwrap();

        let second = Duration::from_millis(2);
        let question = DnsQuestion::at_name(primary_name.clone(), RecordType::A);
        let mut reply = reply_from_answers(&question, &[&ipv4.octets()]);
        reply.stamp_discovery_receipt(second);
        plan.addresses(primary, question.record_type(), Ok(reply), second).unwrap();

        let before_delay = Duration::from_millis(5);
        assert!(plan.next(before_delay, |_| None, |_| true).is_none());

        let question = DnsQuestion::at_name(primary_name, RecordType::Aaaa);
        let mut reply = reply_from_answers(&question, &[]);
        assert!(!reply.is_nxdomain());
        assert_eq!(reply.records().count(), 0);
        reply.stamp_discovery_receipt(before_delay);
        plan.addresses(primary, question.record_type(), Ok(reply), before_delay)
            .unwrap();

        let selected = plan.next(before_delay, |_| None, |_| true).unwrap();
        assert_eq!(plan.services[selected.service].priority, 1);
        assert_eq!(plan.services[selected.service].target, primary);
        assert_eq!(selected.endpoint, SocketAddr::new(ipv4.into(), 443));
    }

    #[test]
    fn lower_service_waits_only_during_the_shared_resolution_window() {
        use crate::dns::reply_from_answers;

        enum PreferredResult {
            Address,
            Empty,
            Delayed,
        }

        let origin = Url::parse("https://origin.example:8443/").unwrap();
        let origin_name = DnsName::parse(&origin.host).unwrap();
        let https = DnsQuestion::for_https_origin(&origin).unwrap();
        let preferred_name = DnsName::parse("primary.example").unwrap();
        let service = reply_from_answers(
            &https,
            &[
                b"\0\x02\0\0\x03\0\x02\x24\xe3",
                b"\0\x01\x07primary\x07example\0\0\x03\0\x02\x24\xe4",
            ],
        );
        let backup_ip = Ipv4Addr::new(192, 0, 2, 42);
        let preferred_ip: Ipv6Addr = "2001:db8::41".parse().unwrap();
        let first = Duration::from_millis(5);
        let cutoff = first + RESOLUTION_DELAY;

        for result in [PreferredResult::Address, PreferredResult::Empty, PreferredResult::Delayed] {
            let mut plan = Plan::new(origin_name.clone(), false, None).unwrap();
            plan.https_answer(&origin, &https, &https, &service, Duration::ZERO, |_| Ok(0))
                .unwrap();
            let preferred = plan.targets.iter().position(|target| target.name == preferred_name)
                .unwrap();
            let a = DnsQuestion::at_name(origin_name.clone(), RecordType::A);
            let mut backup = reply_from_answers(&a, &[&backup_ip.octets()]);
            backup.stamp_discovery_receipt(first);
            plan.addresses(0, RecordType::A, Ok(backup), first).unwrap();
            assert!(
                plan.next(first, |_| None, |_| true).is_none(),
                "a lower-priority address must give the unresolved preferred group its head start"
            );
            assert!(plan.next(cutoff - Duration::from_millis(1), |_| None, |_| true).is_none());

            let before_cutoff = Duration::from_millis(12);
            if !matches!(result, PreferredResult::Delayed) {
                let a = DnsQuestion::at_name(preferred_name.clone(), RecordType::A);
                plan.addresses(preferred, RecordType::A, Ok(reply_from_answers(&a, &[])), before_cutoff)
                    .unwrap();
            }
            let aaaa = DnsQuestion::at_name(preferred_name.clone(), RecordType::Aaaa);
            match result {
                PreferredResult::Address => {
                    let reply = reply_from_answers(&aaaa, &[&preferred_ip.octets()]);
                    plan.addresses(preferred, RecordType::Aaaa, Ok(reply), before_cutoff).unwrap();
                    let next = plan.next(before_cutoff, |_| None, |_| true).unwrap();
                    assert_eq!(plan.services[next.service].priority, 1);
                    assert_eq!(next.endpoint, SocketAddr::new(preferred_ip.into(), 9444));
                }
                PreferredResult::Empty => {
                    let reply = reply_from_answers(&aaaa, &[]);
                    plan.addresses(preferred, RecordType::Aaaa, Ok(reply), before_cutoff).unwrap();
                    let next = plan.next(before_cutoff, |_| None, |_| true).unwrap();
                    assert_eq!(plan.services[next.service].priority, 2);
                    assert_eq!(next.endpoint, SocketAddr::new(backup_ip.into(), 9443));
                }
                PreferredResult::Delayed => {
                    let next = plan.next(cutoff, |_| None, |_| true).unwrap();
                    assert_eq!(plan.services[next.service].priority, 2);
                    assert_eq!(next.endpoint, SocketAddr::new(backup_ip.into(), 9443));
                    plan.examine(next).unwrap();
                    plan.record_start(next, 1);
                    let later = cutoff + Duration::from_millis(3);
                    let reply = reply_from_answers(&aaaa, &[&preferred_ip.octets()]);
                    plan.addresses(preferred, RecordType::Aaaa, Ok(reply), later).unwrap();
                    let next = plan.next(later, |_| None, |_| true).unwrap();
                    assert_eq!(plan.services[next.service].priority, 1);
                    assert_eq!(next.endpoint, SocketAddr::new(preferred_ip.into(), 9444));
                }
            }
        }
    }


    #[test]
    fn empty_service_group_leaves_ready_groups_in_priority_order() {
        use crate::dns::reply_from_answers;

        let origin = Url::parse("https://origin.example/").unwrap();
        let lookup = DnsQuestion::for_https_origin(&origin).unwrap();
        let mut plan = Plan::new(lookup.name().clone(), false, None).unwrap();
        let https = reply_from_answers(
            &lookup,
            &[
                b"\0\x03\x04last\x07example\0\0\x03\0\x02\x24\xe4",
                b"\0\x01\x05empty\x07example\0",
                b"\0\x02\x05ready\x07example\0\0\x03\0\x02\x24\xe3",
            ],
        );
        plan.https_answer(&origin, &lookup, &lookup, &https, Duration::ZERO, |_| {
            panic!("distinct service priorities need no shuffle")
        })
        .unwrap();

        let empty = DnsName::parse("empty.example").unwrap();
        let empty_target = plan.targets.iter().position(|target| target.name == empty).unwrap();
        let now = Duration::from_millis(5);
        for family in [RecordType::Aaaa, RecordType::A] {
            let q = DnsQuestion::at_name(empty.clone(), family);
            let reply = reply_from_answers(&q, &[]);
            plan.addresses(empty_target, q.record_type(), Ok(reply), now)
                .unwrap();
        }

        // The lowest-priority service answers before the preferred ready service.
        for (host, addresses) in [
            ("last.example", &[&[198, 51, 100, 30][..]][..]),
            ("ready.example", &[&[192, 0, 2, 20][..], &[192, 0, 2, 21][..]][..]),
            ("origin.example", &[&[203, 0, 113, 10][..]][..]),
        ] {
            let name = DnsName::parse(host).unwrap();
            let target = plan.targets.iter().position(|target| target.name == name).unwrap();
            let q = DnsQuestion::at_name(name, RecordType::A);
            let reply = reply_from_answers(&q, addresses);
            plan.addresses(target, q.record_type(), Ok(reply), now).unwrap();
        }

        for (ip, port, priority) in [
            (Ipv4Addr::new(192, 0, 2, 20), 9443, 2),
            (Ipv4Addr::new(192, 0, 2, 21), 9443, 2),
            (Ipv4Addr::new(198, 51, 100, 30), 9444, 3),
            (Ipv4Addr::new(203, 0, 113, 10), 443, u32::MAX),
        ] {
            let candidate = plan.next(now, |_| None, |_| true).unwrap();
            assert_eq!(candidate.endpoint, SocketAddr::new(ip.into(), port));
            assert_eq!(plan.services[candidate.service].priority, priority);
            plan.examine(candidate).unwrap();
            plan.record_start(candidate, 1);
        }
        assert!(plan.next(now, |_| None, |_| true).is_none());
    }

    #[test]
    fn resolution_delay_uses_the_first_receipt_across_service_groups() {
        use crate::dns::reply_from_answers;

        let origin = Url::parse("https://origin.example/").unwrap();
        let lookup = DnsQuestion::for_https_origin(&origin).unwrap();
        let mut plan = Plan::new(lookup.name().clone(), true, None).unwrap();
        let services = reply_from_answers(
            &lookup,
            &[b"\0\x01\x04edge\x07example\0", b"\0\x02\0"],
        );
        plan.https_answer(&origin, &lookup, &lookup, &services, Duration::ZERO, |_| {
            panic!("distinct priorities need no shuffle")
        })
        .unwrap();

        let drained = Duration::from_millis(24);
        // The origin queue is drained before the alternate-target queue.
        // The alternate address actually arrived first.
        let origin_q = DnsQuestion::at_name(lookup.name().clone(), RecordType::A);
        let mut origin_reply = reply_from_answers(&origin_q, &[&[192, 0, 2, 20]]);
        origin_reply.stamp_discovery_receipt(Duration::from_millis(18));
        plan.addresses(0, origin_q.record_type(), Ok(origin_reply), drained)
            .unwrap();
        let edge_q = DnsQuestion::new("edge.example", RecordType::A).unwrap();
        assert_eq!(&plan.targets[1].name, edge_q.name());
        let mut edge_reply = reply_from_answers(&edge_q, &[&[198, 51, 100, 30]]);
        edge_reply.stamp_discovery_receipt(Duration::ZERO);
        plan.addresses(1, edge_q.record_type(), Ok(edge_reply), drained)
            .unwrap();

        assert!(plan.next(drained, |_| None, |_| true).is_none());
        let candidate = plan
            .next(Duration::from_millis(25), |_| None, |_| true)
            .expect("the resolution delay has elapsed since the first receipt");
        assert_eq!(plan.services[candidate.service].priority, 1);
        assert_eq!(
            candidate.endpoint,
            SocketAddr::new(Ipv4Addr::new(198, 51, 100, 30).into(), 443)
        );
    }

    #[test]
    fn newest_failure_can_use_lower_group_after_its_other_query_completes() {
        use crate::dns::reply_from_answers;

        let ipv4 = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 42));
        let ipv6: IpAddr = "2001:db8::42".parse().unwrap();
        for (prefer_ipv6, first_family, other_family, first_ip, other_ip) in [
            (true, RecordType::Aaaa, RecordType::A, ipv6, ipv4),
            (false, RecordType::A, RecordType::Aaaa, ipv4, ipv6),
        ] {
            let origin = Url::parse("https://origin.example/").unwrap();
            let lookup = DnsQuestion::for_https_origin(&origin).unwrap();
            let mut plan = Plan::new(lookup.name().clone(), prefer_ipv6, None).unwrap();
            let services = reply_from_answers(
                &lookup,
                &[b"\0\x01\0", b"\0\x02\x04edge\x07example\0"],
            );
            plan.https_answer(&origin, &lookup, &lookup, &services, Duration::ZERO, |_| {
                panic!("distinct priorities need no shuffle")
            })
            .unwrap();

            for (target, family, ip) in [(0, first_family, first_ip), (1, other_family, other_ip)] {
                let q = DnsQuestion::at_name(plan.targets[target].name.clone(), family);
                let mut reply = match ip {
                    IpAddr::V4(ip) => reply_from_answers(&q, &[&ip.octets()]),
                    IpAddr::V6(ip) => reply_from_answers(&q, &[&ip.octets()]),
                };
                reply.stamp_discovery_receipt(Duration::ZERO);
                plan.addresses(target, family, Ok(reply), Duration::ZERO).unwrap();
            }

            let mut pacing = Pacing::default();
            let first = plan.next(Duration::ZERO, |_| None, |_| true).unwrap();
            assert_eq!(plan.services[first.service].priority, 1);
            assert_eq!(first.endpoint.ip(), first_ip);
            plan.examine(first).unwrap();
            plan.record_start(first, usize::from(first_ip.is_ipv4()));
            pacing.started(0, Duration::ZERO);

            let failed = Duration::from_millis(8);
            assert!(!pacing.allows_start(failed));
            pacing.failed(0);
            assert!(pacing.allows_start(failed));
            assert!(plan.next(failed, |_| None, |_| true).is_none());

            // A bounded address query can complete with a transport error.
            let completed = Duration::from_millis(12);
            plan.addresses(1, first_family, Err(DnsError::Transport(HttpError::Io)), completed)
                .unwrap();
            assert!(pacing.allows_start(completed));
            let next = plan.next(completed, |_| None, |_| true).unwrap();
            assert_eq!(plan.services[next.service].priority, 2);
            assert_eq!(next.endpoint.ip(), other_ip);

            plan.examine(next).unwrap();
            plan.record_start(next, usize::from(other_ip.is_ipv4()));
            pacing.started(1, completed);
            assert!(!pacing.allows_start(completed));
        }
    }

    #[test]
    fn same_time_address_replies_preserve_first_family_in_either_order() {
        use crate::dns::reply_from_answers;

        let origin = Url::parse("https://origin.example/").unwrap();
        let lookup = DnsQuestion::for_https_origin(&origin).unwrap();
        let v4 = Ipv4Addr::new(192, 0, 2, 20).octets();
        let ipv6: Ipv6Addr = "2001:db8::20".parse().unwrap();
        let v6 = ipv6.octets();
        let a = DnsQuestion::at_name(lookup.name().clone(), RecordType::A);
        let aaaa = DnsQuestion::at_name(lookup.name().clone(), RecordType::Aaaa);
        let answer_a = (&a, &v4[..]);
        let answer_aaaa = (&aaaa, &v6[..]);

        for answers in [[answer_a, answer_aaaa], [answer_aaaa, answer_a]] {
            let mut plan = Plan::new(lookup.name().clone(), true, None).unwrap();
            let reply = reply_from_answers(&lookup, &[b"\0\x01\0"]);
            plan.https_answer(&origin, &lookup, &lookup, &reply, Duration::ZERO, |_| {
                panic!("one service needs no shuffle")
            })
            .unwrap();

            let observed = Duration::from_millis(5);
            for (question, record) in answers {
                let mut reply = reply_from_answers(question, &[record]);
                reply.stamp_discovery_receipt(observed);
                plan.addresses(0, question.record_type(), Ok(reply), observed)
                    .unwrap();
            }

            let selected = plan.next(observed, |_| None, |_| true).unwrap();
            assert_eq!(plan.services[selected.service].priority, 1);
            assert_eq!(selected.endpoint, SocketAddr::new(ipv6.into(), 443));
        }
    }

    #[test]
    fn service_keeps_resolver_order_across_equally_ranked_addresses() {
        use crate::dns::reply_from_answers;

        let origin = Url::parse("https://origin.example/").unwrap();
        let lookup = DnsQuestion::for_https_origin(&origin).unwrap();
        let reply = reply_from_answers(&lookup, &[b"\0\x01\0"]);
        let mut plan = Plan::new(lookup.name().clone(), true, None).unwrap();
        plan.https_answer(&origin, &lookup, &lookup, &reply, Duration::ZERO, |_| {
            panic!("one service needs no shuffle")
        })
        .unwrap();

        let addresses = [9, 3, 7].map(|suffix| Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, suffix));
        let wire = addresses.map(|address| address.octets());
        let question = DnsQuestion::at_name(lookup.name().clone(), RecordType::Aaaa);
        let received = Duration::from_millis(5);
        let mut reply = reply_from_answers(&question, &[&wire[0], &wire[1], &wire[2]]);
        reply.stamp_discovery_receipt(received);
        plan.addresses(0, question.record_type(), Ok(reply), received)
            .unwrap();

        for (index, address) in addresses.into_iter().enumerate() {
            let now = received + ATTEMPT_DELAY * index as u32;
            let selected = plan.next(now, |_| None, |_| true).unwrap();
            assert_eq!(plan.services[selected.service].priority, 1);
            assert_eq!(selected.endpoint, SocketAddr::new(address.into(), 443));
            plan.examine(selected).unwrap();
            plan.record_start(selected, 0);
        }
        assert!(plan.next(received + ATTEMPT_DELAY * 3, |_| None, |_| true).is_none());
    }

    #[test]
    fn equal_priority_shuffle_preserves_service_priority_and_group_membership() {
        let mut plan = Plan::new(DnsName::parse("fixture.example").unwrap(), true, None).unwrap();
        plan.https = true;
        plan.targets[0].answered = [true, true];
        for (priority, port) in [(1, 1), (2, 2), (1, 3), (2, 4), (1, 5)] {
            let mut service = without_https(priority, port, 0);
            service.hints[0].push(Ipv6Addr::from(u128::from(port)).into());
            plan.services.push(service);
        }

        let mut draws = Vector::new();
        shuffle_equal_priority(&mut plan.services, |count| {
            draws.push(count);
            Ok(count - 1)
        })
        .unwrap();
        assert_eq!(&draws[..], &[3, 2, 2]);
        for (service, (priority, port)) in plan.services.iter().zip([(1, 5), (2, 4), (1, 1), (2, 2), (1, 3)]) {
            assert_eq!((service.priority, service.port), (priority, port));
            assert_eq!(&service.hints[0][..], &[IpAddr::V6(Ipv6Addr::from(u128::from(port)))]);
        }
        let first = plan.next(Duration::ZERO, |_| None, |_| true).unwrap();
        assert_eq!(first.endpoint.port(), 5);
    }

    #[test]
    fn native_path_preference_requires_observations_for_the_service_group() {
        let mut plan = Plan::new(DnsName::parse("fixture.example").unwrap(), true, None).unwrap();
        plan.https = true;
        plan.targets[0].answered = [true, true];
        let near = "2001:db8:1::2".parse::<IpAddr>().unwrap();
        let far = "2001:db8:2::2".parse::<IpAddr>().unwrap();
        let source = SelectedSource::new("2001:db8:1::1".parse().unwrap(), 64, false).unwrap();
        let mut service = without_https(1, 443, 0);
        service.hints[0] = [near, far].into();
        plan.services.push(service);

        let native = |candidate: Candidate| {
            let path = if candidate.endpoint.ip() == near {
                PathTransport::Encapsulated
            } else {
                PathTransport::Native
            };
            Some(source.with_path_transport(path))
        };
        let partial = |candidate: Candidate| {
            Some(if candidate.endpoint.ip() == near {
                source
            } else {
                source.with_path_transport(PathTransport::Native)
            })
        };
        assert_eq!(
            plan.next(Duration::ZERO, native, |_| true).unwrap().endpoint.ip(),
            far
        );
        assert_eq!(
            plan.next(Duration::ZERO, partial, |_| true).unwrap().endpoint.ip(),
            near
        );
    }

    #[test]
    fn unknown_source_deprecation_leaves_other_destination_rules_active() {
        let mut plan = Plan::new(DnsName::parse("fixture.example").unwrap(), true, None).unwrap();
        plan.https = true;
        plan.targets[0].answered = [true, true];
        let near: IpAddr = "2001:db8:1::2".parse().unwrap();
        let far: IpAddr = "2001:db8:2::2".parse().unwrap();
        let source: IpAddr = "2001:db8:1::1".parse().unwrap();
        let mut service = without_https(1, 443, 0);
        service.hints[0] = [far, near].into();
        plan.services.push(service);

        let choose = |far_deprecation, observed_paths| {
            plan.next(
                Duration::ZERO,
                |candidate| {
                    let is_near = candidate.endpoint.ip() == near;
                    let status = if is_near {
                        SourceDeprecation::Deprecated
                    } else {
                        far_deprecation
                    };
                    let selected = SelectedSource::new_with_deprecation(source, 64, status).unwrap();
                    Some(if observed_paths {
                        let path = if is_near {
                            PathTransport::Encapsulated
                        } else {
                            PathTransport::Native
                        };
                        selected.with_path_transport(path)
                    } else {
                        selected
                    })
                },
                |_| true,
            )
            .unwrap()
            .endpoint
            .ip()
        };

        assert_eq!(choose(SourceDeprecation::Unknown, false), near);
        assert_eq!(choose(SourceDeprecation::Preferred, false), far);
        assert_eq!(choose(SourceDeprecation::Unknown, true), far);
    }

    #[test]
    fn conflicting_deprecation_for_the_same_source_leaves_prefix_order_active() {
        use address_row_mapping::{
            AddressLifetimes, AddressRowState, Ipv6AddressRow, LinuxIpv6AddressFlags, OwnerAddressRead,
        };
        use core::num::NonZeroU64;
        use mrml_runtime::Instant;

        let mut plan = Plan::new(DnsName::parse("fixture.example").unwrap(), true, None).unwrap();
        plan.https = true;
        plan.targets[0].answered = [true, true];
        let near: IpAddr = "2001:db8:1::2".parse().unwrap();
        let far: IpAddr = "2001:db8:2::2".parse().unwrap();
        let local: Ipv6Addr = "2001:db8:1::1".parse().unwrap();
        let mut service = without_https(1, 443, 0);
        service.hints[0] = [far, near].into();
        plan.services.push(service);
        let sampled_at = Instant::now();

        let choose = |far_interface| {
            plan.next(
                Duration::ZERO,
                |candidate| {
                    let deprecated = candidate.endpoint.ip() == near;
                    let interface = if deprecated { 4 } else { far_interface };
                    let interface = NonZeroU64::new(interface).unwrap();
                    let source = SelectedSource::new_with_deprecation(
                        local.into(),
                        64,
                        SourceDeprecation::Unknown,
                    )
                    .unwrap()
                    .with_owner_interface(interface);
                    let observation = OwnerAddressRead {
                        generation: 1u64,
                        endpoint: candidate.endpoint,
                        transport: candidate.transport,
                        source: source.identity().unwrap(),
                        sampled_at,
                        owner_freshness: Duration::from_secs(1),
                    }
                    .deprecation_observation(Ipv6AddressRow {
                        generation: 1,
                        address: local,
                        prefix_len: 64,
                        owner_interface: interface,
                        state: AddressRowState::Linux(LinuxIpv6AddressFlags {
                            deprecated,
                            ..LinuxIpv6AddressFlags::default()
                        }),
                        lifetimes: Some(AddressLifetimes {
                            preferred_seconds: if deprecated { 0 } else { 4 },
                            valid_seconds: 20,
                        }),
                    })
                    .unwrap();
                    Some(source.with_deprecation(observation.deprecation))
                },
                |_| true,
            )
            .unwrap()
            .endpoint
            .ip()
        };

        // Conflicting reports for interface 4 cannot outrank a closer prefix.
        assert_eq!(choose(4), near);
        // The same address on distinct interfaces can legitimately differ.
        assert_eq!(choose(5), far);
    }

    #[test]
    fn refresh_requires_an_expired_positive_answer_and_a_current_https_binding() {
        use crate::dns::{reply_from_answers, reply_from_answers_with_ttl};

        let origin = Url::parse("https://origin.example/").unwrap();
        let https = DnsQuestion::for_https_origin(&origin).unwrap();
        let mut binding = reply_from_answers_with_ttl(&https, &[b"\0\x01\0"], 2);
        binding.stamp_discovery_receipt(Duration::ZERO);
        let mut plan = Plan::new(https.name().clone(), true, None).unwrap();
        plan.https_answer(&origin, &https, &https, &binding, Duration::ZERO, |_| Ok(0))
            .unwrap();
        let a = DnsQuestion::at_name(https.name().clone(), RecordType::A);
        plan.addresses(0, RecordType::A, Ok(reply_from_answers(&a, &[])), Duration::ZERO)
            .unwrap();
        assert!(plan.expired_address_query(Duration::from_secs(1), [false; 2]).is_none());

        let aaaa = DnsQuestion::at_name(https.name().clone(), RecordType::Aaaa);
        let ip: Ipv6Addr = "2001:db8::41".parse().unwrap();
        let mut answer = reply_from_answers_with_ttl(&aaaa, &[&ip.octets()], 1);
        answer.stamp_discovery_receipt(Duration::ZERO);
        plan.addresses(0, RecordType::Aaaa, Ok(answer), Duration::ZERO).unwrap();
        assert!(plan.expired_address_query(Duration::from_millis(999), [false; 2]).is_none());

        let cutoff = Duration::from_secs(1);
        let (target, question) = plan.expired_address_query(cutoff, [false; 2]).unwrap();
        assert_eq!(target, 0);
        assert_eq!(question.name(), aaaa.name());
        assert_eq!(question.record_type(), RecordType::Aaaa);
        assert!(plan.next(cutoff, |_| None, |_| true).is_none());
        assert!(plan.expired_address_query(Duration::from_secs(2), [false; 2]).is_none());
    }

    #[test]
    fn elapsed_address_ttl_retires_only_unstarted_candidates() {
        let mut plan = Plan::new(DnsName::parse("fixture.example").unwrap(), false, None).unwrap();
        plan.https = true;
        plan.targets[0].answered = [true, true];
        plan.targets[0].answers[1] = Some(AddressAnswer {
            addresses: [Ipv4Addr::new(192, 0, 2, 1).into(), Ipv4Addr::new(192, 0, 2, 2).into()]
                .into(),
            expires: Some(Duration::from_secs(3)),
        });
        let mut service = without_https(1, 443, 0);
        service.hints[1].push(Ipv4Addr::new(192, 0, 2, 3).into());
        plan.services.push(service);

        let before = Duration::from_millis(2999);
        let expiry = Duration::from_secs(3);
        let first = plan.next(before, |_| None, |_| true).unwrap();
        plan.examine(first).unwrap();
        plan.record_start(first, 1);
        let waiting = plan.next(before, |_| None, |_| true).unwrap();
        assert!(waiting.address_is_current(before));
        assert!(!waiting.address_is_current(expiry));
        assert!(plan.next(expiry, |_| None, |_| true).is_none());
        assert_eq!(plan.attempts_started, 1);
    }

    #[test]
    fn skipped_candidates_leave_the_admitted_start_budget_available() {
        let mut plan = Plan::new(DnsName::parse("fixture.example").unwrap(), true, None).unwrap();
        plan.https = true;
        plan.targets[0].answered = [true, true];
        let mut service = without_https(1, 443, 0);
        let address: Ipv6Addr = "2001:db8::".parse().unwrap();
        for suffix in 1..=MAX_ATTEMPTS as u128 {
            service.hints[0].push(Ipv6Addr::from(u128::from(address) + suffix).into());
        }
        service.hints[1] = [
            Ipv4Addr::new(192, 0, 2, 1).into(),
            Ipv4Addr::new(192, 0, 2, 2).into(),
        ]
        .into();
        plan.services.push(service);

        // These ordinary IPv6 choices were examined and skipped by policy.
        for _ in 0..MAX_ATTEMPTS {
            let candidate = plan.next(Duration::ZERO, |_| None, |_| true).unwrap();
            assert!(candidate.endpoint.is_ipv6());
            plan.examine(candidate).unwrap();
        }
        assert_eq!(plan.attempts_started, 0);
        assert_eq!(plan.last_started_family[0], None);

        let admitted = plan.next(Duration::ZERO, |_| None, |_| true).unwrap();
        assert!(admitted.endpoint.is_ipv4());
        for port in 1..MAX_ATTEMPTS as u16 {
            let earlier = Candidate {
                endpoint: SocketAddr::new(admitted.endpoint.ip(), port),
                ..admitted
            };
            plan.examine(earlier).unwrap();
            plan.record_start(earlier, 1);
        }
        plan.examine(admitted).unwrap();
        plan.record_start(admitted, 1);
        assert_eq!(plan.attempts_started, MAX_ATTEMPTS);
        assert!(plan.next(Duration::ZERO, |_| None, |_| true).is_none());
        assert_eq!(plan.check_search_limit(1), Ok(()));
        assert_eq!(plan.check_search_limit(0), Err(HappyEyeballsError::Limit));
    }

    #[test]
    fn examined_candidate_cap_also_leaves_in_flight_attempts_eligible() {
        let mut plan = Plan::new(DnsName::parse("fixture.example").unwrap(), true, None).unwrap();
        plan.https = true;
        plan.targets[0].answered = [true, true];
        let mut service = without_https(1, 443, 0);
        service.hints[0].push("2001:db8::5".parse().unwrap());
        plan.services.push(service);
        let fresh = plan.next(Duration::ZERO, |_| None, |_| true).unwrap();
        for port in 1..=MAX_EXAMINED_CANDIDATES as u16 {
            plan.examine(Candidate {
                endpoint: SocketAddr::new(fresh.endpoint.ip(), port),
                ..fresh
            })
            .unwrap();
        }
        assert_eq!(plan.attempts_started, 0);
        assert!(plan.next(Duration::ZERO, |_| None, |_| true).is_none());
        assert_eq!(plan.check_search_limit(1), Ok(()));
        assert_eq!(plan.check_search_limit(0), Err(HappyEyeballsError::Limit));
    }

    #[test]
    fn expired_https_chain_does_not_start_another_candidate() {
        let mut plan = Plan::new(DnsName::parse("fixture.example").unwrap(), true, None).unwrap();
        plan.https = true;
        plan.https_expires = Some(Duration::from_secs(5));
        plan.targets[0].answered = [true, true];
        let mut service = without_https(1, 443, 0);
        service.hints[0].push("2001:db8::1".parse().unwrap());
        service.hints[0].push("2001:db8::2".parse().unwrap());
        plan.services.push(service);

        let first = plan.next(Duration::from_secs(4), |_| None, |_| true).unwrap();
        plan.examined.push(first);
        assert!(plan.next(Duration::from_secs(4), |_| None, |_| true).is_some());
        assert!(!plan.https_current(Duration::from_secs(5)));
        assert!(plan.next(Duration::from_secs(5), |_| None, |_| true).is_none());
        assert_eq!(&plan.examined[..], &[first]);
    }

    #[test]
    fn pref64_probe_only_defers_ipv4_candidates_that_need_translation() {
        let mut plan = Plan::new(DnsName::parse("fixture.example").unwrap(), true, None).unwrap();
        plan.https = true;
        plan.targets[0].answered = [true, true];
        let native: IpAddr = "2001:db8::5".parse().unwrap();
        let translated: IpAddr = "192.0.2.5".parse().unwrap();
        let direct: Ipv4Addr = "192.0.2.6".parse().unwrap();
        let mut service = without_https(1, 443, 0);
        service.hints = [[native].into(), [translated, direct.into()].into()];
        plan.services.push(service);

        let available = |ip| ip == direct;
        let before_deadline = Duration::from_millis(999);
        let ready = |ip| !needs_pref64(ip, available);
        let first = plan.next(before_deadline, |_| None, ready).unwrap();
        assert_eq!(first.endpoint.ip(), native);
        plan.examined.push(first);
        plan.last_started_family[0] = Some(0);
        let second = plan.next(before_deadline, |_| None, ready).unwrap();
        assert_eq!(second.endpoint.ip(), IpAddr::V4(direct));
        plan.examined.push(second);
        assert!(plan.next(before_deadline, |_| None, ready).is_none());

        let prefix = Nat64Prefix::new("2001:db8:64::".parse().unwrap(), 96).unwrap();
        let completed = Some((before_deadline, Some(prefix)));
        assert_eq!(prefix_result(PREF64_TIMEOUT, PREF64_TIMEOUT, completed), Some(Some(prefix)));
        plan.set_nat64(Some(prefix));
        let resumed = plan.next(PREF64_TIMEOUT, |_| None, |_| true).unwrap();
        assert_eq!(resumed.endpoint.ip(), translated);
        assert_eq!(
            dial_endpoint(resumed.endpoint, false, plan.nat64),
            Some(SocketAddr::new(prefix.synthesize("192.0.2.5".parse().unwrap()).into(), 443))
        );
    }

    #[test]
    fn pref64_probe_cutoff_does_not_wait_for_a_late_worker_result() {
        let prefix = Nat64Prefix::new("2001:db8:64::".parse().unwrap(), 96).unwrap();
        let deadline = Duration::from_millis(100);
        assert_eq!(prefix_result(deadline, deadline - Duration::from_millis(1), None), None);
        assert_eq!(prefix_result(deadline, deadline, None), Some(None));
        assert_eq!(prefix_result(deadline, deadline, Some((deadline, Some(prefix)))), Some(None));
    }

    #[test]
    fn shared_request_head_keeps_origin_and_framing_under_client_control() {
        let origin = Url::parse("https://www.example:8443/resource").unwrap();
        let allowed = [
            ("accept", "application/json"),
            ("if-none-match", "\"sample\""),
        ];
        assert!(validate_request_head(&origin, "mrml/test", &allowed).is_ok());
        for name in ["host", "content-length", "connection", "te", ":authority"] {
            assert!(validate_request_head(&origin, "mrml/test", &[(name, "sample")]).is_err());
        }

        let repeated = [("accept", "*/*"); MAX_CALLER_HEADER_FIELDS + 1];
        assert!(validate_request_head(&origin, "mrml/test", &repeated).is_err());
        let part = [b'a'; MAX_REQUEST_HEAD_BYTES / 2];
        let part = core::str::from_utf8(&part).unwrap();
        assert!(validate_request_head(&origin, "mrml/test", &[("x-tag", part)]).is_ok());
        assert!(
            validate_request_head(&origin, "mrml/test", &[("x-tag", part), ("x-label", part)])
                .is_err()
        );
    }

    #[test]
    fn service_order_uses_source_rank_then_interleaves_from_the_first_family() {
        let mut plan = Plan::new(DnsName::parse("fixture.example").unwrap(), true, None).unwrap();
        plan.https = true;
        plan.first_address = Some(Duration::ZERO);
        plan.targets[0].answered = [true, true];
        let nearer: IpAddr = "2001:db8:1::a".parse().unwrap();
        let farther: IpAddr = "2001:db8:2::a".parse().unwrap();
        let ipv4: IpAddr = "192.0.2.4".parse().unwrap();

        let mut service = without_https(1, 8443, 0);
        service.hints = [[farther, nearer].into(), [ipv4].into()];
        plan.services.push(service);
        let mut lower_priority = without_https(2, 443, 0);
        lower_priority.hints[0].push(Ipv6Addr::LOCALHOST.into());
        plan.services.push(lower_priority);

        let source = |candidate: Candidate| {
            let (ip, prefix) = if candidate.endpoint.is_ipv6() {
                ("2001:db8:1::1", 64)
            } else {
                ("192.0.2.2", 24)
            };
            SelectedSource::new(ip.parse().unwrap(), prefix, false)
        };
        let first = plan.next(Duration::ZERO, source, |_| true).unwrap();
        assert_eq!(first.endpoint, SocketAddr::new(nearer, 8443));
        plan.examined.push(first);
        plan.last_started_family[0] = Some(0);
        assert_eq!(
            plan.next(Duration::ZERO, source, |_| true).unwrap().endpoint,
            SocketAddr::new(ipv4, 8443)
        );
    }

    #[test]
    fn partial_source_information_keeps_default_precedence_and_dns_ties() {
        let mut plan = Plan::new(DnsName::parse("fixture.example").unwrap(), true, None).unwrap();
        plan.https = true;
        plan.targets[0].answered = [true, true];
        let original: IpAddr = "2001:db8:2::1".parse().unwrap();
        let nearer: IpAddr = "2001:db8:1::a".parse().unwrap();
        let mut service = without_https(1, 443, 0);
        service.hints[0] = [original, nearer].into();
        plan.services.push(service);
        let source = |candidate: Candidate| {
            (candidate.endpoint.ip() == nearer)
                .then(|| SelectedSource::new("2001:db8:1::1".parse().unwrap(), 64, false).unwrap())
        };
        assert_eq!(
            plan.next(Duration::ZERO, source, |_| true).unwrap().endpoint.ip(),
            original
        );
    }

    #[test]
    fn nat64_simulated_route_uses_the_prefix_only_when_ipv4_has_no_route() {
        let prefix = Nat64Prefix::new("2001:db8:64::".parse().unwrap(), 96).unwrap();
        let ipv4: SocketAddr = "192.0.2.33:8443".parse().unwrap();
        let synthesized: SocketAddr = "[2001:db8:64::c000:221]:8443".parse().unwrap();
        assert_eq!(dial_endpoint(ipv4, true, Some(prefix)), Some(ipv4));
        assert_eq!(dial_endpoint(ipv4, false, Some(prefix)), Some(synthesized));
        assert_eq!(dial_endpoint(ipv4, false, None), None);
        assert_eq!(
            dial_endpoint(synthesized, false, Some(prefix)),
            Some(synthesized)
        );
        for local in ["127.0.0.1:8443", "169.254.0.2:8443", "0.0.0.2:8443"] {
            assert_eq!(
                dial_endpoint(local.parse().unwrap(), false, Some(prefix)),
                None
            );
        }

        let mut plan = Plan::new(DnsName::parse("fixture.example").unwrap(), true, None).unwrap();
        plan.https = true;
        plan.targets[0].answered = [true, true];
        let mut service = without_https(1, 8443, 0);
        service.hints = [[synthesized.ip()].into(), [ipv4.ip()].into()];
        plan.services.push(service);
        plan.set_nat64(Some(prefix));
        let candidate = plan.next(Duration::ZERO, |_| None, |_| true).unwrap();
        assert_eq!(candidate.endpoint, ipv4);
        plan.examined.push(candidate);
        assert!(plan.next(Duration::ZERO, |_| None, |_| true).is_none());
    }

    #[test]
    fn well_known_prefix_only_represents_global_unicast() {
        for ip in [
            "0.0.0.2", "10.0.0.2", "100.64.0.2", "127.0.0.1", "169.254.0.2",
            "172.31.0.2", "192.0.0.170", "192.0.2.2", "192.88.99.2", "192.168.0.2",
            "198.19.0.2", "198.51.100.2", "203.0.113.2", "224.0.0.2", "240.0.0.2",
            "255.255.255.255",
        ] {
            let ip = ip.parse().unwrap();
            let endpoint = SocketAddr::new(IpAddr::V4(ip), 8443);
            assert!(!well_known_prefix_destination(ip));
            assert_eq!(dial_endpoint(endpoint, true, Some(WELL_KNOWN_PREFIX)), Some(endpoint));
            assert_eq!(dial_endpoint(endpoint, false, Some(WELL_KNOWN_PREFIX)), None);
            let embedded = SocketAddr::new(WELL_KNOWN_PREFIX.synthesize(ip).into(), 8443);
            assert_eq!(dial_endpoint(embedded, false, None), None);
        }

        for ip in ["192.0.0.9", "192.0.0.10", "192.31.196.1"] {
            let ip = ip.parse().unwrap();
            let endpoint = SocketAddr::new(IpAddr::V4(ip), 8443);
            let embedded = SocketAddr::new(WELL_KNOWN_PREFIX.synthesize(ip).into(), 8443);
            assert!(well_known_prefix_destination(ip));
            assert_eq!(dial_endpoint(endpoint, false, Some(WELL_KNOWN_PREFIX)), Some(embedded));
            assert_eq!(dial_endpoint(embedded, false, None), Some(embedded));
        }
    }

    #[test]
    fn nat64_round_trips_all_rfc6052_prefix_lengths() {
        use super::*;
        let ip = Ipv4Addr::new(192, 0, 2, 33);
        for len in [32, 40, 48, 56, 64, 96] {
            let prefix = Nat64Prefix::new("2001:db8::".parse().unwrap(), len).unwrap();
            let address = prefix.synthesize(ip);
            assert_eq!(prefix.extract(address), Some(ip));
            assert_eq!(prefix.extract("2001:db9::".parse().unwrap()), None);
        }
        let prefix = Nat64Prefix::new("64:ff9b::".parse().unwrap(), 96).unwrap();
        assert_eq!(
            prefix.synthesize(ip),
            "64:ff9b::c000:221".parse::<Ipv6Addr>().unwrap()
        );
        let a = prefix.synthesize(Ipv4Addr::new(192, 0, 0, 170));
        let b = prefix.synthesize(Ipv4Addr::new(192, 0, 0, 171));
        assert_eq!(
            Nat64Prefix::from_resolver_answers([a, b].into_iter()),
            Some(prefix)
        );
        assert_eq!(Nat64Prefix::from_resolver_answers([a].into_iter()), None);
    }
    use super::*;

    #[test]
    fn pref64_discovers_a_single_non96_prefix_from_matching_markers() {
        // The first IPv4 octet is before the reserved octet in a /56.
        // Keep the wire values independent of Nat64Prefix::synthesize.
        let first: Ipv6Addr = "2001:db8:1234:56c0:0:aa::".parse().unwrap();
        let second: Ipv6Addr = "2001:db8:1234:56c0:0:ab::".parse().unwrap();
        let other_second: Ipv6Addr = "2001:db8:1234:57c0:0:ab::".parse().unwrap();
        let incompatible = Nat64Prefix::from_resolver_answers([first, other_second].into_iter());
        assert_eq!(incompatible, None);

        let discovered =
            Nat64Prefix::from_resolver_answers([other_second, second, first].into_iter());
        let expected = Nat64Prefix::new("2001:db8:1234:5600::".parse().unwrap(), 56).unwrap();
        assert_eq!(discovered, Some(expected));

        let logical: SocketAddr = "192.0.2.33:8443".parse().unwrap();
        let translated: SocketAddr = "[2001:db8:1234:56c0:0:221::]:8443".parse().unwrap();
        assert_eq!(dial_endpoint(logical, false, incompatible), None);
        assert_eq!(dial_endpoint(logical, false, discovered), Some(translated));
        assert_eq!(dial_endpoint(logical, true, discovered), Some(logical));
    }

    #[test]
    fn exhaustion_after_candidate_evaluation_keeps_the_original_deadline() {
        let timeout = Duration::from_millis(100);
        let clock = core::cell::Cell::new(timeout - Duration::from_millis(1));
        let mut plan = Plan::new(DnsName::parse("origin.example").unwrap(), false, None).unwrap();
        let lookup = DnsQuestion::new("origin.example", RecordType::A).unwrap();
        let answer = crate::dns::reply_from_answers(&lookup, &[&[192, 0, 2, 42]]);
        plan.addresses(0, RecordType::A, Ok(answer), clock.get()).unwrap();
        let origin = Url::parse("https://origin.example/").unwrap();
        let https = DnsQuestion::for_https_origin(&origin).unwrap();
        let empty = crate::dns::reply_from_answers(&https, &[]);
        plan.https_answer(&origin, &https, &https, &empty, clock.get(), |_| Ok(0))
            .unwrap();
        let candidate = plan.next(clock.get(), |_| None, |_| true).unwrap();
        plan.examine(candidate).unwrap();

        for error in [HappyEyeballsError::NoConnection, HappyEyeballsError::NoUsableIpv4Route] {
            assert_eq!(
                finish_establishment::<()>(clock.get(), timeout, Err(error)),
                Err(error)
            );
        }

        // Ordinary candidate evaluation used the last millisecond without
        // starting an attempt. The operation now ends at its original limit.
        clock.set(timeout);
        assert_eq!(plan.attempts_started, 0);
        assert!(plan.next(clock.get(), |_| None, |_| true).is_none());
        for error in [HappyEyeballsError::NoConnection, HappyEyeballsError::NoUsableIpv4Route] {
            assert_eq!(
                finish_establishment::<()>(clock.get(), timeout, Err(error)),
                Err(HappyEyeballsError::Deadline)
            );
        }
    }

    #[test]
    fn approved_winner_dispatches_only_before_the_original_deadline() {
        use core::cell::Cell;

        let origin = Url::parse("https://origin.example:8443/").unwrap();
        let endpoint = SocketAddr::from(([192, 0, 2, 42], 9443));
        let timeout = Duration::from_millis(100);
        let before_deadline = timeout - Duration::from_millis(1);

        for (route_checked_at, dispatch_expected) in [
            (before_deadline, true),
            (timeout, false),
            (timeout + Duration::from_millis(1), false),
        ] {
            let clock = Cell::new(before_deadline);
            let route_checked = Cell::new(false);
            let dispatched = Cell::new(None);
            let result = dispatch_after_route_check(
                || {
                    assert!(!route_checked.replace(true));
                    // Spend the simulated time in revalidation instead of a
                    // wall-clock delay during a loopback DNS and TLS race.
                    clock.set(route_checked_at);
                    true
                },
                || {
                    assert!(route_checked.get());
                    clock.get()
                },
                timeout,
                || {
                    assert!(dispatched.replace(Some(endpoint)).is_none());
                    Ok(origin.authority())
                },
            );

            assert!(route_checked.get());
            if dispatch_expected {
                assert_eq!(result, Ok(Text::from("origin.example:8443")));
                assert_eq!(dispatched.get(), Some(endpoint));
            } else {
                assert_eq!(result, Err(HappyEyeballsError::Deadline));
                assert_eq!(dispatched.get(), None);
            }
        }
    }

    #[test]
    fn invalidated_route_takes_precedence_at_the_dispatch_deadline() {
        use core::cell::Cell;

        let timeout = Duration::from_millis(100);
        let clock = Cell::new(timeout - Duration::from_millis(1));
        let result: Result<(), _> = dispatch_after_route_check(
            || {
                // The selected route stops being current during final revalidation.
                clock.set(timeout);
                false
            },
            || panic!("invalidated route must return before sampling the deadline"),
            timeout,
            || panic!("invalidated route must never dispatch"),
        );

        assert_eq!(clock.get(), timeout);
        assert_eq!(result, Err(HappyEyeballsError::NetworkChanged));
    }

    #[test]
    fn simultaneous_address_replies_keep_the_started_winner_until_the_deadline() {
        use crate::dns::reply_from_answers;

        let origin = Url::parse("https://origin.example:8443/").unwrap();
        let https = DnsQuestion::for_https_origin(&origin).unwrap();
        let name = DnsName::parse(&origin.host).unwrap();
        let ipv4 = DnsQuestion::at_name(name.clone(), RecordType::A);
        let ipv6 = DnsQuestion::at_name(name.clone(), RecordType::Aaaa);
        let timeout = Duration::from_millis(100);
        let received_at = timeout - Duration::from_millis(1);
        let clock = core::cell::Cell::new(Duration::ZERO);
        let first_ipv4 = Ipv4Addr::new(192, 0, 2, 41);
        let first_ipv6: Ipv6Addr = "2001:db8::41".parse().unwrap();
        let late_ipv4 = Ipv4Addr::new(192, 0, 2, 42);
        let late_ipv6: Ipv6Addr = "2001:db8::42".parse().unwrap();
        for prefer_ipv6 in [false, true] {
            clock.set(Duration::ZERO);
            let mut plan = Plan::new(name.clone(), prefer_ipv6, None).unwrap();
            let service = reply_from_answers(&https, &[b"\0\x01\0\0\x03\0\x02\x24\xe3"]);
            plan.https_answer(&origin, &https, &https, &service, clock.get(), |_| Ok(0))
                .unwrap();
            let first_family = if prefer_ipv6 { &ipv6 } else { &ipv4 };
            let initial = if prefer_ipv6 {
                reply_from_answers(&ipv6, &[&first_ipv6.octets()])
            } else {
                reply_from_answers(&ipv4, &[&first_ipv4.octets()])
            };
            plan.addresses(0, first_family.record_type(), Ok(initial), clock.get())
                .unwrap();
            let started = plan.next(clock.get(), |_| None, |_| true).unwrap();
            plan.examine(started).unwrap();
            plan.record_start(started, usize::from(started.endpoint.is_ipv4()));

            // Both replies and the already-started connection complete in this
            // observation. As in the loop, fold the replies in first.
            clock.set(received_at);
            for (question, mut answer) in [
                (&ipv4, reply_from_answers(&ipv4, &[&late_ipv4.octets()])),
                (&ipv6, reply_from_answers(&ipv6, &[&late_ipv6.octets()])),
            ] {
                answer.stamp_discovery_receipt(clock.get());
                plan.addresses(0, question.record_type(), Ok(answer), clock.get())
                    .unwrap();
            }
            let next = plan.next(clock.get(), |_| None, |_| true).unwrap();
            assert_ne!(next.endpoint, started.endpoint);
            let completed_ip: IpAddr = if prefer_ipv6 {
                first_ipv6.into()
            } else {
                first_ipv4.into()
            };
            let offered = (started.endpoint, origin.authority());
            assert_eq!(
                finish_establishment(clock.get(), timeout, Ok(offered)),
                Ok((
                    SocketAddr::new(completed_ip, 9443),
                    Text::from("origin.example:8443"),
                ))
            );

            // The same completion is too late if cleanup or the final route
            // observation uses the last millisecond of the original budget.
            clock.set(timeout);
            assert_eq!(
                finish_establishment(clock.get(), timeout, Ok(started.endpoint)),
                Err(HappyEyeballsError::Deadline)
            );
            assert_eq!(plan.attempts_started, 1);
        }
    }


    #[test]
    fn late_tcp_progress_leaves_fallback_ready_at_the_attempt_cutoff() {
        let mut pacing = Pacing::default();
        let attempt_cutoff = Duration::from_secs(3);
        pacing.started(0, Duration::ZERO);
        pacing.tcp_connected(0, attempt_cutoff - Duration::from_millis(50), attempt_cutoff);

        assert!(!pacing.allows_start(attempt_cutoff - Duration::from_millis(1)));
        assert!(
            pacing.allows_start(attempt_cutoff),
            "the expired attempt must not keep its fallback pending"
        );
    }

    #[test]
    fn timely_tcp_progress_still_delays_the_next_attempt() {
        let mut pacing = Pacing::default();
        pacing.started(0, Duration::ZERO);
        pacing.tcp_connected(0, Duration::from_millis(100), Duration::from_secs(3));

        assert!(!pacing.allows_start(Duration::from_millis(349)));
        assert!(pacing.allows_start(Duration::from_millis(350)));
    }


    #[test]
    fn newest_explicit_failure_advances_pacing_without_restarting_old_timer() {
        let mut pacing = Pacing::default();
        assert!(pacing.allows_start(Duration::ZERO));
        pacing.started(0, Duration::ZERO);
        assert!(!pacing.allows_start(Duration::from_millis(249)));
        assert!(pacing.allows_start(Duration::from_millis(250)));
        pacing.started(1, Duration::from_millis(250));
        pacing.tcp_connected(1, Duration::from_millis(300), Duration::from_millis(3250));
        assert!(!pacing.allows_start(Duration::from_millis(500)));
        pacing.failed(0);
        assert!(!pacing.allows_start(Duration::from_millis(251)));
        pacing.failed(1);
        assert!(pacing.allows_start(Duration::from_millis(251)));
    }

    #[test]
    fn failure_rearms_only_the_newest_attempts_deadline() {
        fn tick(pacing: &mut Pacing, starts: &mut Vector<u64>, millis: u64, count: usize) {
            let now = Duration::from_millis(millis);
            if pacing.allows_start(now) {
                pacing.started(starts.len(), now);
                starts.push(millis);
            }
            assert_eq!(starts.len(), count, "at {millis} ms");
        }

        let mut pacing = Pacing::default();
        let mut starts = Vector::new();
        tick(&mut pacing, &mut starts, 0, 1);
        tick(&mut pacing, &mut starts, 249, 1);
        tick(&mut pacing, &mut starts, 250, 2);
        pacing.tcp_connected(1, Duration::from_millis(300), Duration::from_millis(3250));
        pacing.failed(0);
        tick(&mut pacing, &mut starts, 320, 2);
        tick(&mut pacing, &mut starts, 500, 2);
        tick(&mut pacing, &mut starts, 549, 2);
        tick(&mut pacing, &mut starts, 550, 3);
        pacing.failed(2);
        tick(&mut pacing, &mut starts, 555, 4);
        tick(&mut pacing, &mut starts, 555, 4);
        tick(&mut pacing, &mut starts, 800, 4);
        tick(&mut pacing, &mut starts, 804, 4);
        tick(&mut pacing, &mut starts, 805, 5);
        assert_eq!(&starts[..], &[0, 250, 550, 555, 805]);
    }

    #[test]
    fn selected_address_source_tracks_an_answer_replacing_a_hint() {
        use crate::dns::reply_from_answers;

        let origin = Url::parse("https://origin.example/").unwrap();
        let lookup = DnsQuestion::for_https_origin(&origin).unwrap();
        let mut plan = Plan::new(lookup.name().clone(), false, None).unwrap();
        let ip = Ipv4Addr::new(192, 0, 2, 42);
        let https = reply_from_answers(&lookup, &[b"\0\x01\0\0\x04\0\x04\xc0\0\x02\x2a"]);
        plan.https_answer(&origin, &lookup, &lookup, &https, Duration::ZERO, |_| {
            panic!("one service needs no shuffle")
        })
        .unwrap();

        let hint = plan.next(Duration::ZERO, |_| None, |_| true).unwrap();
        assert_eq!(hint.endpoint, SocketAddr::new(ip.into(), 443));
        assert_eq!(hint.address_source, DirectAddressSource::HttpsHint);

        let received = Duration::from_millis(8);
        let question = DnsQuestion::at_name(lookup.name().clone(), RecordType::A);
        let reply = reply_from_answers(&question, &[&ip.octets()]);
        plan.addresses(0, question.record_type(), Ok(reply), received)
            .unwrap();
        let answer = plan.next(received, |_| None, |_| true).unwrap();
        assert_eq!(answer.endpoint, hint.endpoint);
        assert_eq!(answer.transport, hint.transport);
        assert_eq!(answer.service, hint.service);
        assert_eq!(answer.address_source, DirectAddressSource::AddressRecord);
        assert_eq!(hint.address_source, DirectAddressSource::HttpsHint);
    }

    #[test]
    fn service_hints_survive_a_temporary_address_lookup_failure() {
        let origin = DnsName::parse("fixture.example").unwrap();
        let mut plan = Plan::new(origin, true, None).unwrap();
        plan.https = true;
        let mut service = without_https(1, 443, 0);
        service.hints[0].push(Ipv6Addr::LOCALHOST.into());
        plan.services.push(service);
        plan.addresses(
            0,
            RecordType::Aaaa,
            Err(DnsError::DnsFailure(2)),
            Duration::ZERO,
        )
        .unwrap();
        assert!(
            plan.next(Duration::ZERO, |_| None, |_| true)
                .unwrap()
                .endpoint
                .is_ipv6()
        );
    }

    #[test]
    fn resolution_delay_and_late_preferred_addresses() {
        let origin = DnsName::parse("fixture.example").unwrap();
        let mut plan = Plan::new(origin, true, None).unwrap();
        plan.https = true;
        plan.services.push(without_https(u32::MAX, 443, 0));
        plan.first_address = Some(Duration::ZERO);
        plan.targets[0].answers[1] = Some(AddressAnswer {
            addresses: [IpAddr::V4(Ipv4Addr::LOCALHOST)].into(),
            expires: None,
        });
        assert!(plan.next(Duration::from_millis(24), |_| None, |_| true).is_none());
        let first = plan.next(Duration::from_millis(25), |_| None, |_| true).unwrap();
        assert!(first.endpoint.is_ipv4());
        plan.examined.push(first);
        plan.targets[0].answers[0] = Some(AddressAnswer {
            addresses: [IpAddr::V6(Ipv6Addr::LOCALHOST)].into(),
            expires: None,
        });
        assert!(
            plan.next(Duration::from_millis(26), |_| None, |_| true)
                .unwrap()
                .endpoint
                .is_ipv6()
        );
        plan.targets[0].answers[0].as_mut().unwrap().expires = Some(Duration::from_millis(27));
        assert!(plan.next(Duration::from_millis(27), |_| None, |_| true).is_none());
    }
}

#[cfg(test)]
#[path = "operator_outcome_example.rs"]
mod operator_outcome_example;

#[cfg(test)]
pub(crate) fn get_with_authenticated_loopback_peer_for_test(
    url: &str,
    endpoint: SocketAddr,
    peer: TlsClientStream,
    route: &mut impl DirectRoutePolicy,
    timeout: Duration,
) -> Result<(), HappyEyeballsError> {
    use crate::dns::reply_from_answers;
    use mrml_runtime::SpinMutex;

    #[derive(Clone)]
    struct PreparedPeer {
        endpoint: SocketAddr,
        answers: Receiver<DnsObservation>,
        peer: Shared<SpinMutex<Option<Connection>>>,
    }

    impl RaceIo for PreparedPeer {
        type Established = Connection;
        type Response = ();

        fn discover(
            &self,
            _: &Url,
            _: IoBudget,
            _: &SocketRoute,
        ) -> Result<DnsDiscovery, DiscoveryError> {
            Ok(DnsDiscovery::with_queued_answers_for_test(self.answers.clone()))
        }

        fn query(&self, _: &DnsQuestion, _: IoBudget, _: &SocketRoute) -> Result<DnsReply, DnsError> {
            panic!("the prepared peer only needs the queued origin answers");
        }

        fn establish(
            &self,
            origin: &str,
            candidate: Candidate,
            _: IoBudget,
            _: impl FnOnce(),
            _: &SocketRoute,
        ) -> Result<Connection, HttpError> {
            assert_eq!(origin, "localhost");
            assert_eq!(candidate.endpoint, self.endpoint);
            assert_eq!(candidate.transport, DirectTransport::Tcp);
            Ok(self.peer.lock().take().expect("one authenticated peer"))
        }

        fn detach(&self, peer: &mut Connection) -> Result<(), HttpError> {
            peer.finish_bounded_io()
        }

        fn dispatch_get(
            &self,
            _: &Client,
            _: &Url,
            _: &[(&str, &str)],
            _: Connection,
        ) -> Result<(), HttpError> {
            panic!("the withdrawn route must never dispatch HTTP");
        }
    }

    assert!(endpoint.is_ipv6() && endpoint.ip().is_loopback());
    assert_eq!(peer.negotiated_protocol(), Some("http/1.1"));
    let origin = Url::parse(url).unwrap();
    assert_eq!(endpoint.port(), origin.port);
    let (sender, answers) = blocking_channel(3);
    let https = DnsQuestion::for_https_origin(&origin).unwrap();
    let a = DnsQuestion::new(&origin.host, RecordType::A).unwrap();
    let aaaa = DnsQuestion::new(&origin.host, RecordType::Aaaa).unwrap();
    let address = Ipv6Addr::LOCALHOST.octets();
    for (question, records) in [
        (https, &[][..]),
        (a, &[][..]),
        (aaaa, &[&address[..]][..]),
    ] {
        let answer = reply_from_answers(&question, records);
        sender
            .try_send(DnsObservation {
                question,
                answer: Ok(DiscoveryAnswer::Reply(answer)),
            })
            .unwrap();
    }
    Client::new()
        .get_happy_eyeballs_with_io(
            url,
            &[],
            PreparedPeer {
                endpoint,
                answers,
                peer: Shared::new(SpinMutex::new(Some(Connection::Http1(peer)))),
            },
            route,
            timeout,
            SocketRoute::Runtime,
        )
        .map(|_| ())
}
