//! RFC 9250 stub-to-recursive DNS over a dedicated, pinned QUIC connection.
use super::{DnsError, DnsQuestion, DnsReply, HEADER_LEN, MAX_MESSAGE, MAX_NAME};
use crate::{
    QuicClientConnection, QuicConnection, QuicError, QuicFrame, QuicStreamAssembler, QuicVersion,
};
use core::net::{IpAddr, SocketAddr};
use mrml_runtime::{Text, Vector};
use mrml_tls::QuicAlpn;

pub const DOQ_DEFAULT_PORT: u16 = 853;
const NO_ERROR: u64 = 0;
const INTERNAL_ERROR: u64 = 1;
const PROTOCOL_ERROR: u64 = 2;
const UNSPECIFIED_ERROR: u64 = 5;
const LENGTH_LEN: usize = 2;

#[cfg(test)]
#[derive(Default)]
pub(crate) struct DoqClientProgress(core::sync::atomic::AtomicU8);

#[cfg(test)]
impl DoqClientProgress {
    pub(crate) fn connecting(&self) {
        self.0.store(1, core::sync::atomic::Ordering::Release);
    }

    pub(crate) fn connect_result(&self, connected: bool) {
        self.0.store(if connected { 2 } else { 3 }, core::sync::atomic::Ordering::Release);
    }

    fn sending(&self) {
        self.0.store(4, core::sync::atomic::Ordering::Release);
    }

    fn send_result(&self, sent: bool) {
        self.0.store(if sent { 5 } else { 6 }, core::sync::atomic::Ordering::Release);
    }

    pub(crate) fn label(&self) -> &'static str {
        [
            "not entered", "connecting", "connected", "connect failed",
            "sending query", "query sent", "query send failed",
        ][usize::from(self.0.load(core::sync::atomic::Ordering::Acquire))]
    }
}

/// An explicit resolver identity and exact IPv4 or IPv6 endpoint.
/// No bootstrap lookup, migration, 0-RTT, or fallback is attempted.
pub struct DoqResolver {
    host: Text,
    endpoint: SocketAddr,
    version: QuicVersion,
    #[cfg(test)]
    a_progress: Option<mrml_runtime::Shared<DoqClientProgress>>,
    #[cfg(test)]
    aaaa_progress: Option<mrml_runtime::Shared<DoqClientProgress>>,
    #[cfg(test)]
    https_progress: Option<mrml_runtime::Shared<DoqClientProgress>>,
}

impl DoqResolver {
    /// Use UDP 853 by default or configure an alternate port other than 53.
    pub fn new(host: &str, endpoint: SocketAddr) -> Result<Self, DnsError> {
        let ip = endpoint.ip();
        if matches!(endpoint.port(), 0 | 53)
            || ip.is_unspecified()
            || ip.is_multicast()
            || matches!(ip, IpAddr::V4(ip) if ip.is_broadcast())
            || matches!(ip, IpAddr::V6(ip) if ip.to_ipv4_mapped().is_some())
        {
            return Err(DnsError::InvalidEndpoint);
        }
        if host.is_empty()
            || host.len() > 253
            || host.parse::<IpAddr>().is_ok()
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
            return Err(DnsError::InvalidName);
        }
        Ok(Self {
            host: Text::try_from_str(host)
                .map_err(|_| DnsError::Allocation)?
                .to_ascii_lowercase(),
            endpoint,
            version: QuicVersion::V1,
            #[cfg(test)]
            a_progress: None,
            #[cfg(test)]
            aaaa_progress: None,
            #[cfg(test)]
            https_progress: None,
        })
    }

    #[cfg(test)]
    pub(crate) fn with_a_progress(mut self, progress: mrml_runtime::Shared<DoqClientProgress>) -> Self {
        self.a_progress = Some(progress);
        self
    }

    #[cfg(test)]
    pub(crate) fn with_aaaa_progress(
        mut self,
        progress: mrml_runtime::Shared<DoqClientProgress>,
    ) -> Self {
        self.aaaa_progress = Some(progress);
        self
    }

    #[cfg(test)]
    pub(crate) fn with_https_progress(
        mut self,
        progress: mrml_runtime::Shared<DoqClientProgress>,
    ) -> Self {
        self.https_progress = Some(progress);
        self
    }

    /// Select a QUIC version explicitly instead of retrying another version.
    pub fn with_version(mut self, version: QuicVersion) -> Self {
        self.version = version;
        self
    }

    /// Send one query after TLS authenticates the resolver and negotiates
    /// "doq". This profile uses a fresh connection per query. Never use this
    /// direct API as fallback from a Tor or capability-scoped route.
    pub fn query(&self, question: &DnsQuestion) -> Result<DnsReply, DnsError> {
        self.query_with_budget(question, None)
    }

    pub(crate) fn query_bounded(
        &self,
        question: &DnsQuestion,
        budget: mrml_runtime::IoBudget,
        sockets: &crate::direct_socket::SocketRoute,
    ) -> Result<DnsReply, DnsError> {
        self.query_with_budget(question, Some((budget, sockets)))
    }

    fn query_with_budget(
        &self,
        question: &DnsQuestion,
        budget: Option<(mrml_runtime::IoBudget, &crate::direct_socket::SocketRoute)>,
    ) -> Result<DnsReply, DnsError> {
        #[cfg(test)]
        let send_progress = match question.record_type() {
            super::RecordType::A => self.a_progress.as_deref(),
            super::RecordType::Https => self.https_progress.as_deref(),
            _ => None,
        };
        #[cfg(test)]
        let connect_progress = send_progress.or_else(|| {
            self.aaaa_progress
                .as_deref()
                .filter(|_| question.record_type() == super::RecordType::Aaaa)
        });
        #[cfg(test)]
        if let Some(progress) = connect_progress {
            progress.connecting();
        }

        let connection = match budget {
            Some((budget, sockets)) => sockets.quic(
                crate::direct_socket::DirectSocketPurpose::Resolver,
                &self.host,
                self.endpoint,
                self.version,
                QuicAlpn::Dns,
                budget,
            ),
            None => QuicClientConnection::connect_endpoint_with_protocol(
            &self.host,
            self.endpoint,
            self.version,
            QuicAlpn::Dns,
            ),
        };
        #[cfg(test)]
        if let Some(progress) = connect_progress {
            progress.connect_result(connection.is_ok());
        }
        let mut connection = connection.map_err(DnsError::Quic)?;
        let result = exchange(
            &mut connection,
            question,
            #[cfg(test)]
            send_progress,
        );
        let code = match &result {
            Ok(_) | Err(DnsError::DnsFailure(_)) => NO_ERROR,
            Err(DnsError::Allocation | DnsError::Quic(QuicError::Allocation)) => INTERNAL_ERROR,
            Err(DnsError::QuicClosed(_) | DnsError::QuicReset(_)) => return result,
            Err(DnsError::MalformedReply | DnsError::QuestionMismatch | DnsError::Truncated)
            | Err(DnsError::Quic(
                QuicError::InvalidFrame | QuicError::ProtocolViolation | QuicError::FlowControl,
            )) => PROTOCOL_ERROR,
            _ => UNSPECIFIED_ERROR,
        };
        connection.close_application(code);
        result
    }
}

fn exchange(
    connection: &mut QuicConnection,
    question: &DnsQuestion,
    #[cfg(test)] send_progress: Option<&DoqClientProgress>,
) -> Result<DnsReply, DnsError> {
    let mut question_wire = [0; HEADER_LEN + MAX_NAME + 4];
    let len = question.encode(&mut question_wire);
    let mut framed_query = Vector::new();
    framed_query
        .try_extend_from_slice(&(len as u16).to_be_bytes())
        .and_then(|()| framed_query.try_extend_from_slice(&question_wire[..len]))
        .map_err(|_| DnsError::Allocation)?;

    let id = connection.open_bidi_stream().map_err(DnsError::Quic)?;
    #[cfg(test)]
    if let Some(progress) = send_progress {
        progress.sending();
    }
    let send = connection.send_frames_flow_controlled(&[QuicFrame::Stream {
        id,
        offset: 0,
        fin: true,
        data: framed_query,
    }]);
    #[cfg(test)]
    if let Some(progress) = send_progress {
        progress.send_result(send.is_ok());
    }
    send.map_err(DnsError::Quic)?;

    let mut response = QuicStreamAssembler::new(MAX_MESSAGE + LENGTH_LEN);
    loop {
        for frame in connection.receive_frames().map_err(DnsError::Quic)? {
            match frame {
                QuicFrame::Stream {
                    id: incoming,
                    offset,
                    fin,
                    data,
                } if incoming == id => {
                    response
                        .insert(offset, &data, fin)
                        .map_err(DnsError::Quic)?;
                }
                QuicFrame::ResetStream {
                    id: incoming, code, ..
                } if incoming == id => {
                    return Err(DnsError::QuicReset(code));
                }
                QuicFrame::ApplicationClose { code, .. }
                | QuicFrame::ConnectionClose { code, .. } => {
                    return Err(DnsError::QuicClosed(code));
                }
                QuicFrame::StopSending { .. }
                | QuicFrame::Stream { .. }
                | QuicFrame::ResetStream { .. } => {
                    return Err(DnsError::Quic(QuicError::ProtocolViolation));
                }
                _ => {}
            }
        }
        if let Some(body) = one_message(response.contiguous(), response.is_finished())? {
            let mut packet = Vector::new();
            packet
                .try_extend_from_slice(body)
                .map_err(|_| DnsError::Allocation)?;
            return DnsReply::parse_with_transport(question, packet, true);
        }
    }
}

fn one_message(bytes: &[u8], fin: bool) -> Result<Option<&[u8]>, DnsError> {
    if bytes.len() < LENGTH_LEN {
        return if fin {
            Err(DnsError::MalformedReply)
        } else {
            Ok(None)
        };
    }
    let size = usize::from(u16::from_be_bytes([bytes[0], bytes[1]]));
    let expected = LENGTH_LEN + size;
    if size < HEADER_LEN || bytes.len() > expected || (fin && bytes.len() != expected) {
        return Err(DnsError::MalformedReply);
    }
    Ok(fin.then_some(&bytes[LENGTH_LEN..]))
}

#[cfg(test)]
mod tests {
    use super::*;
    use core::net::Ipv6Addr;

    #[test]
    fn waits_for_fin_and_rejects_bad_framing() {
        let mut valid = [0; 14];
        valid[1] = 12;
        assert_eq!(one_message(&valid, true), Ok(Some(&valid[2..])));
        assert_eq!(one_message(&valid, false), Ok(None));
        assert_eq!(one_message(&valid[..1], false), Ok(None));
        assert_eq!(
            one_message(&valid[..1], true),
            Err(DnsError::MalformedReply)
        );
        assert_eq!(
            one_message(&valid[..13], true),
            Err(DnsError::MalformedReply)
        );
        assert_eq!(one_message(&[0, 0], true), Err(DnsError::MalformedReply));
        let mut trailing = [0; 28];
        trailing[..14].copy_from_slice(&valid);
        trailing[14..].copy_from_slice(&valid);
        assert_eq!(one_message(&trailing, false), Err(DnsError::MalformedReply));
    }

    #[test]
    fn decodes_framed_https_service_reply_after_fin() {
        use crate::dns::{DnsRecord, RecordType, tests::wire_reply_from_answers};
        use crate::service_binding::HttpsAlpnSupport;

        let question = DnsQuestion::new("origin.example", RecordType::Https).unwrap();
        let packet = wire_reply_from_answers(
            &question,
            &[b"\0\x01\0\0\x01\0\x03\x02h3\0\x02\0\0\0\x03\0\x02\x20\xfb"],
        );
        let prefix = u16::try_from(packet.len()).unwrap().to_be_bytes();
        let mut stream = QuicStreamAssembler::new(MAX_MESSAGE + LENGTH_LEN);
        stream.insert(0, &prefix, false).unwrap();
        stream.insert(2, &packet, false).unwrap();
        assert_eq!(
            one_message(stream.contiguous(), stream.is_finished()),
            Ok(None)
        );

        stream.insert(2 + packet.len() as u64, &[], true).unwrap();
        let body = one_message(stream.contiguous(), stream.is_finished())
            .unwrap()
            .unwrap();
        let mut wire = Vector::new();
        wire.try_extend_from_slice(body).unwrap();
        let reply = DnsReply::parse_with_transport(&question, wire, true).unwrap();
        let Some(DnsRecord::Https(binding)) = reply.records().next() else {
            panic!("expected HTTPS service record");
        };

        let protocols = binding
            .https_service_protocols(
                443,
                HttpsAlpnSupport {
                    http1: true,
                    http2: true,
                    http3: true,
                },
            )
            .unwrap();
        assert_eq!(protocols.port(), 8443);
        assert_eq!(protocols.quic_alpn().next(), Some(b"h3".as_slice()));
        assert_eq!(protocols.tcp_alpn().next(), None);
    }

    #[test]
    fn requires_explicit_doq_endpoints() {
        for port in [0, 53] {
            assert!(matches!(
                DoqResolver::new(
                    "resolver.example",
                    SocketAddr::from((Ipv6Addr::LOCALHOST, port))
                ),
                Err(DnsError::InvalidEndpoint)
            ));
        }
        let v6 = SocketAddr::from((Ipv6Addr::LOCALHOST, DOQ_DEFAULT_PORT));
        assert!(DoqResolver::new("resolver.example", v6).is_ok());
        let broadcast = SocketAddr::from(([255; 4], DOQ_DEFAULT_PORT));
        assert!(matches!(
            DoqResolver::new("resolver.example", broadcast),
            Err(DnsError::InvalidEndpoint)
        ));
        assert!(matches!(
            DoqResolver::new("bad_name", v6),
            Err(DnsError::InvalidName)
        ));
    }
}
