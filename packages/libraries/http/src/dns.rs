//! Configured, direct DNS over HTTPS for independent A, AAAA and HTTPS queries.
//! It does not discover resolvers, choose endpoints, retry, or make routing decisions.

#[path = "doq.rs"]
mod doq;
pub use doq::{DOQ_DEFAULT_PORT, DoqResolver};
#[cfg(test)]
pub(crate) use doq::DoqClientProgress;

#[path = "dns_discovery.rs"]
mod discovery;
pub use discovery::{
    DiscoveryAnswer, DiscoveryError, DnsDiscovery, DnsDiscoveryPoll, DnsDiscoveryStatus,
    DnsObservation, EncryptedResolver,
};

pub(crate) use discovery::{answer_https_target, sample_record_index, start_bounded_discovery};

use crate::service_binding::ServiceBinding;
use crate::{Client, HttpError, Url};
use core::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
use core::ops::Range;
use mrml_runtime::Vector;

const HEADER_LEN: usize = 12;
const MAX_NAME: usize = 255;
const MAX_MESSAGE: usize = u16::MAX as usize;
const MAX_RECORDS: usize = 256;
const MAX_POINTERS: usize = 32;
const MAX_ALIASES: usize = 16;
const INTERNET: u16 = 1;
const CNAME: u16 = 5;
const OPT: u16 = 41;
const DNS_MEDIA_TYPE: &str = "application/dns-message";

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DnsError {
    InvalidName,
    InvalidEndpoint,
    DiscoveryCancelled,
    AliasLoop,
    Random,
    MalformedReply,
    QuestionMismatch,
    Truncated,
    DnsFailure(u8),
    HttpResponse,
    Limit,
    Allocation,
    Transport(HttpError),
    Quic(crate::QuicError),
    QuicClosed(u64),
    QuicReset(u64),
}

/// A, AAAA, or HTTPS; each is a separate DNS question.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u16)]
pub enum RecordType {
    A = 1,
    Aaaa = 28,
    Https = 65,
}

/// Absolute, case-insensitive DNS name. The wire representation preserves
/// label boundaries, including on compressed names returned by the server.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DnsName {
    wire: [u8; MAX_NAME],
    len: usize,
}

impl DnsName {
    /// Accept ASCII host labels (IDNs must already be in A-label form) and
    /// underscore service labels. A terminal dot is optional. No search path.
    pub fn parse(name: &str) -> Result<Self, DnsError> {
        let mut result = Self::empty();
        let name = name.strip_suffix('.').unwrap_or(name);
        if name.is_empty() {
            return Err(DnsError::InvalidName);
        }
        for label in name.split('.') {
            if label.is_empty()
                || label.len() > 63
                || !label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
            {
                return Err(DnsError::InvalidName);
            }
            result.push_label(label.as_bytes())?;
        }
        Ok(result)
    }

    pub fn wire(&self) -> &[u8] {
        &self.wire[..self.len]
    }

    fn empty() -> Self {
        Self {
            wire: [0; MAX_NAME],
            len: 1,
        }
    }

    fn push_label(&mut self, label: &[u8]) -> Result<(), DnsError> {
        let end = self.len + label.len();
        if end >= MAX_NAME {
            return Err(DnsError::Limit);
        }
        self.wire[self.len - 1] = label.len() as u8;
        for (slot, value) in self.wire[self.len..end].iter_mut().zip(label) {
            *slot = value.to_ascii_lowercase();
        }
        self.len = end + 1;
        Ok(())
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DnsQuestion {
    name: DnsName,
    record_type: RecordType,
}

impl DnsQuestion {
    pub fn name(&self) -> &DnsName {
        &self.name
    }

    pub const fn record_type(&self) -> RecordType {
        self.record_type
    }

    pub fn new(name: &str, record_type: RecordType) -> Result<Self, DnsError> {
        Ok(Self {
            name: DnsName::parse(name)?,
            record_type,
        })
    }

    /// RFC 9460 port-prefix naming applies only to the HTTPS question.
    /// Address queries still use the ordinary hostname.
    pub fn for_https_origin(origin: &Url) -> Result<Self, DnsError> {
        if origin.port == 443 {
            return Self::new(&origin.host, RecordType::Https);
        }
        if origin.port == 0 {
            return Err(DnsError::InvalidName);
        }
        let name = mrml_runtime::mrml_format!("_{}._https.{}", origin.port, origin.host);
        Self::new(&name, RecordType::Https)
    }

    pub(crate) fn at_name(name: DnsName, record_type: RecordType) -> Self {
        Self { name, record_type }
    }

    fn encode(&self, output: &mut [u8; HEADER_LEN + MAX_NAME + 4]) -> usize {
        // The HTTP exchange or dedicated QUIC stream binds the reply: ID zero
        // is recommended for DoH and required for DoQ.
        output[..HEADER_LEN].copy_from_slice(&[0, 0, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0]);
        let end = HEADER_LEN + self.name.len;
        output[HEADER_LEN..end].copy_from_slice(self.name.wire());
        output[end..end + 2].copy_from_slice(&(self.record_type as u16).to_be_bytes());
        output[end + 2..end + 4].copy_from_slice(&INTERNET.to_be_bytes());
        end + 4
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DnsRecord<'a> {
    A(Ipv4Addr),
    Aaaa(Ipv6Addr),
    Https(ServiceBinding<'a>),
}

/// A validated reply from a single HTTP exchange. An empty reply can either
/// be NXDOMAIN or no matching data; neither is a transport error.
pub struct DnsReply {
    packet: Vector<u8>,
    records: Vector<Range<usize>>,
    canonical_name: DnsName,
    record_type: RecordType,
    nonexistent: bool,
    minimum_ttl: Option<u32>,
    minimum_positive_ttl: Option<u32>,
    discovery_received_at: Option<core::time::Duration>,
    discovery_expires_at: Option<core::time::Duration>,
}

impl DnsReply {
    pub fn canonical_name(&self) -> &DnsName {
        &self.canonical_name
    }

    pub fn is_nxdomain(&self) -> bool {
        self.nonexistent
    }

    pub(crate) fn minimum_ttl(&self) -> Option<u32> {
        self.minimum_ttl
    }

    pub(crate) fn discovery_received_at(&self) -> Option<core::time::Duration> {
        self.discovery_received_at
    }

    pub(crate) fn discovery_expires_at(&self) -> Option<core::time::Duration> {
        self.discovery_expires_at
    }

    pub(crate) fn stamp_discovery_receipt(&mut self, received: core::time::Duration) {
        self.discovery_received_at = Some(received);
        self.discovery_expires_at = self.minimum_positive_ttl.map(|ttl| {
            received.saturating_add(core::time::Duration::from_secs(u64::from(ttl)))
        });
    }

    fn limit_ttl(&mut self, ttl: Option<u32>) {
        self.minimum_ttl = min_ttl(self.minimum_ttl, ttl);
    }

    /// Only the requested RRset from the Answer section is exposed. Neither
    /// Additional-section addresses nor unrelated answer owners become routes.
    pub fn records(&self) -> impl Iterator<Item = DnsRecord<'_>> {
        self.records
            .iter()
            .filter_map(|range| decode_record(self.record_type, &self.packet[range.clone()]))
    }

    fn parse(question: &DnsQuestion, packet: Vector<u8>) -> Result<Self, DnsError> {
        Self::parse_with_transport(question, packet, false)
    }

    fn parse_with_transport(
        question: &DnsQuestion,
        packet: Vector<u8>,
        over_quic: bool,
    ) -> Result<Self, DnsError> {
        use DnsError::{Limit, MalformedReply, QuestionMismatch};
        let bytes = &packet[..];
        if bytes.len() > MAX_MESSAGE {
            return Err(Limit);
        }
        let header = bytes.get(..HEADER_LEN).ok_or(MalformedReply)?;
        let flags = u16::from_be_bytes([header[2], header[3]]);
        // QR must be set, OPCODE must be QUERY, and the lone reserved bit
        // must be zero. AD/CD are not used as local DNSSEC evidence.
        if flags & 0xf840 != 0x8000 || u16_at(header, 4)? != 1 {
            return Err(MalformedReply);
        }
        if flags & 0x0200 != 0 {
            return Err(DnsError::Truncated);
        }
        let code = (flags & 0xf) as u8;
        let answers = usize::from(u16_at(header, 6)?);
        let authority = usize::from(u16_at(header, 8)?);
        let additional = usize::from(u16_at(header, 10)?);
        let total = answers + authority + additional;
        if total > MAX_RECORDS {
            return Err(Limit);
        }

        let (name, mut offset) = name_at(bytes, HEADER_LEN)?;
        if u16_at(header, 0)? != 0
            || name != question.name
            || u16_at(bytes, offset)? != question.record_type as u16
            || u16_at(bytes, offset + 2)? != INTERNET
        {
            return Err(QuestionMismatch);
        }
        offset += 4;
        let answer_start = offset;
        let mut seen_opt = false;
        for index in 0..total {
            let rr = resource_at(bytes, offset)?;
            if rr.kind == OPT {
                // We request no EDNS options; still check the extended RCODE
                // rather than misrepresent BADVERS as an empty success reply.
                if index < answers + authority || rr.owner.wire() != [0] || seen_opt {
                    return Err(MalformedReply);
                }
                seen_opt = true;
                if rr.ttl >> 16 != 0 {
                    return Err(MalformedReply);
                }
                let mut options = &bytes[rr.data.clone()];
                while !options.is_empty() {
                    let option = u16_at(options, 0)?;
                    let length = usize::from(u16_at(options, 2)?);
                    if over_quic && option == 11 {
                        return Err(MalformedReply);
                    }
                    options = options.get(4 + length..).ok_or(MalformedReply)?;
                }
            }
            offset = rr.data.end;
        }
        if offset != bytes.len() {
            return Err(MalformedReply);
        }
        if !matches!(code, 0 | 3) {
            return Err(DnsError::DnsFailure(code));
        }

        // Walk the in-message CNAME chain without persisting or trusting any
        // unrelated names. Rescans are bounded by MAX_RECORDS * MAX_ALIASES.
        let mut current = question.name.clone();
        let mut minimum_ttl = None;
        let mut minimum_positive_ttl = None;
        for depth in 0..=MAX_ALIASES {
            let mut alias = None;
            let mut records = Vector::new();
            offset = answer_start;
            for _ in 0..answers {
                let rr = resource_at(bytes, offset)?;
                offset = rr.data.end;
                if rr.class != INTERNET || rr.owner != current {
                    continue;
                }
                if rr.kind == CNAME {
                    let (target, end) = name_at(bytes, rr.data.start)?;
                    if end != rr.data.end
                        || target.wire() == [0]
                        || target == current
                        || alias.as_ref().is_some_and(|known| known != &target)
                    {
                        return Err(MalformedReply);
                    }
                    minimum_ttl = min_ttl(minimum_ttl, Some(rr.ttl));
                    if rr.ttl > 0 {
                        minimum_positive_ttl = min_ttl(minimum_positive_ttl, Some(rr.ttl));
                    }
                    alias = Some(target);
                } else if rr.kind == question.record_type as u16 {
                    if code == 3
                        || decode_record(question.record_type, &bytes[rr.data.clone()]).is_none()
                    {
                        return Err(MalformedReply);
                    }
                    minimum_ttl = min_ttl(minimum_ttl, Some(rr.ttl));
                    if rr.ttl > 0 {
                        minimum_positive_ttl = min_ttl(minimum_positive_ttl, Some(rr.ttl));
                    }
                    records
                        .try_push(rr.data)
                        .map_err(|_| DnsError::Allocation)?;
                }
            }
            match alias {
                None => {
                    return Ok(Self {
                        packet,
                        records,
                        canonical_name: current,
                        record_type: question.record_type,
                        nonexistent: code == 3,
                        minimum_ttl,
                        minimum_positive_ttl,
                        discovery_received_at: None,
                        discovery_expires_at: None,
                    });
                }
                Some(_) if !records.is_empty() => return Err(MalformedReply),
                Some(_) if depth == MAX_ALIASES => return Err(Limit),
                Some(target) => current = target,
            }
        }
        Err(Limit)
    }
}

/// An explicitly configured resolver and bootstrap IP. This is a direct
/// route only: do not use it as fallback for a Tor or capability-scoped route.
pub struct DohResolver {
    url: Url,
    endpoint: SocketAddr,
}

impl DohResolver {
    /// Retains the configured resolver hostname for TLS and HTTP authority.
    /// Does not consult system DNS or connect during construction.
    pub fn new(resolver_url: &str, endpoint: SocketAddr) -> Result<Self, HttpError> {
        let url = Url::parse(resolver_url)?;
        if url.port != endpoint.port() {
            return Err(HttpError::InvalidUrl);
        }
        Ok(Self { url, endpoint })
    }

    /// Run one RFC 8484 POST over authenticated TLS. No redirects, plaintext
    /// fallback, resolver change, DNS cache, cookies or caller-supplied headers.
    pub fn query(&self, question: &DnsQuestion) -> Result<DnsReply, DnsError> {
        self.query_with_transport(question, None)
    }

    pub(crate) fn query_bounded(
        &self,
        question: &DnsQuestion,
        budget: mrml_runtime::IoBudget,
        sockets: &crate::direct_socket::SocketRoute,
    ) -> Result<DnsReply, DnsError> {
        self.query_with_transport(question, Some((budget, sockets)))
    }

    fn query_with_transport(
        &self,
        question: &DnsQuestion,
        budget: Option<(mrml_runtime::IoBudget, &crate::direct_socket::SocketRoute)>,
    ) -> Result<DnsReply, DnsError> {
        let mut wire = [0; HEADER_LEN + MAX_NAME + 4];
        let end = question.encode(&mut wire);
        let headers = [("Content-Type", DNS_MEDIA_TYPE), ("Accept", DNS_MEDIA_TYPE)];
        let mut response = match budget {
            None => Client::new().request_endpoint(
                &self.url, self.endpoint, "POST", &headers, false, &wire[..end],
            ),
            Some((budget, sockets)) => {
                let stream = sockets
                    .tls(
                        crate::direct_socket::DirectSocketPurpose::Resolver,
                        &self.url.host,
                        self.endpoint,
                        &[],
                        budget,
                        || {},
                    )
                    .map_err(|_| DnsError::Transport(HttpError::Tls))?;
                Client::new().request_on_stream(
                    &self.url, stream, "POST", &headers, false, &wire[..end],
                )
            }
        }
        .map_err(DnsError::Transport)?;
        if response.status != 200 || !valid_response_headers(&response.headers) {
            return Err(DnsError::HttpResponse);
        }
        let packet = response
            .read_to_end(MAX_MESSAGE)
            .map_err(|error| match error {
                HttpError::BodyTooLarge => DnsError::Limit,
                _ => DnsError::Transport(error),
            })?;
        DnsReply::parse(question, packet)
    }
}

fn valid_response_headers(headers: &[crate::Header]) -> bool {
    let mut seen_type = false;
    for header in headers {
        if header.name.eq_ignore_ascii_case("content-type") {
            if seen_type || !header.value.trim().eq_ignore_ascii_case(DNS_MEDIA_TYPE) {
                return false;
            }
            seen_type = true;
        } else if header.name.eq_ignore_ascii_case("content-encoding") {
            // DoH has no representation coding in this implementation.
            return false;
        }
    }
    seen_type
}

fn min_ttl(first: Option<u32>, second: Option<u32>) -> Option<u32> {
    match (first, second) {
        (Some(first), Some(second)) => Some(first.min(second)),
        (None, second) => second,
        (first, None) => first,
    }
}

fn decode_record(record_type: RecordType, data: &[u8]) -> Option<DnsRecord<'_>> {
    match record_type {
        RecordType::A => Some(DnsRecord::A(Ipv4Addr::from(
            <[u8; 4]>::try_from(data).ok()?,
        ))),
        RecordType::Aaaa => Some(DnsRecord::Aaaa(Ipv6Addr::from(
            <[u8; 16]>::try_from(data).ok()?,
        ))),
        RecordType::Https => Some(DnsRecord::Https(ServiceBinding::parse(data).ok()?)),
    }
}

fn u16_at(packet: &[u8], offset: usize) -> Result<u16, DnsError> {
    let bytes = packet
        .get(offset..offset + 2)
        .ok_or(DnsError::MalformedReply)?;
    Ok(u16::from_be_bytes([bytes[0], bytes[1]]))
}

fn name_at(packet: &[u8], offset: usize) -> Result<(DnsName, usize), DnsError> {
    let mut name = DnsName::empty();
    let mut pos = offset;
    let mut encoded_end = None;
    // A pointer is a backward reference. Bound both expanded length and
    // pointer indirection (a malicious chain can consist entirely of pointers).
    let mut boundary = packet.len();
    let mut pointers = 0;
    loop {
        let start = pos;
        let marker = *packet
            .get(pos)
            .filter(|_| pos < boundary)
            .ok_or(DnsError::MalformedReply)?;
        pos += 1;
        match marker {
            0 => return Ok((name, encoded_end.unwrap_or(pos))),
            1..=63 => {
                let end = pos + usize::from(marker);
                let label = packet
                    .get(pos..end)
                    .filter(|_| end <= boundary)
                    .ok_or(DnsError::MalformedReply)?;
                name.push_label(label)?;
                pos = end;
            }
            0xc0..=0xff => {
                let low = *packet
                    .get(pos)
                    .filter(|_| pos < boundary)
                    .ok_or(DnsError::MalformedReply)?;
                let target = (usize::from(marker & 0x3f) << 8) | usize::from(low);
                if target < HEADER_LEN || target >= start {
                    return Err(DnsError::MalformedReply);
                }
                pointers += 1;
                if pointers > MAX_POINTERS {
                    return Err(DnsError::Limit);
                }
                encoded_end.get_or_insert(pos + 1);
                boundary = start;
                pos = target;
            }
            _ => return Err(DnsError::MalformedReply),
        }
    }
}

struct Resource {
    owner: DnsName,
    kind: u16,
    class: u16,
    ttl: u32,
    data: Range<usize>,
}

fn resource_at(packet: &[u8], offset: usize) -> Result<Resource, DnsError> {
    let (owner, fixed) = name_at(packet, offset)?;
    let kind = u16_at(packet, fixed)?;
    let class = u16_at(packet, fixed + 2)?;
    let ttl = u32::from_be_bytes(
        packet
            .get(fixed + 4..fixed + 8)
            .ok_or(DnsError::MalformedReply)?
            .try_into()
            .map_err(|_| DnsError::MalformedReply)?,
    );
    let start = fixed + 10;
    let end = start + usize::from(u16_at(packet, fixed + 8)?);
    if end > packet.len() {
        return Err(DnsError::MalformedReply);
    }
    Ok(Resource {
        owner,
        kind,
        class,
        ttl,
        data: start..end,
    })
}

#[cfg(test)]
#[path = "dns_tests.rs"]
mod tests;

#[cfg(test)]
pub(crate) use tests::{reply_from_answers, reply_from_answers_with_ttl, reply_from_cname_and_answer};

#[cfg(test)]
#[path = "dns_operator_report_example.rs"]
mod dns_operator_report_example;
