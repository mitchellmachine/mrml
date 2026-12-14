//! Bounded HTTPS/SVCB RDATA decoder for RFC 9460.
//! This layer performs no DNS lookups, address selection, or network I/O.

const MAX_RDATA: usize = 4096;
const MAX_PARAMS: usize = 32;
const MAX_TARGET_WIRE_BYTES: usize = 255;

pub const MANDATORY: u16 = 0;
pub const ALPN: u16 = 1;
pub const NO_DEFAULT_ALPN: u16 = 2;
pub const PORT: u16 = 3;
pub const IPV4_HINT: u16 = 4;
pub const ECH: u16 = 5;
pub const IPV6_HINT: u16 = 6;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ServiceBindingError {
    Malformed,
    Limit,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ServiceBindingMode {
    Alias,
    Service,
}

/// HTTP ALPN versions the caller's backend can actually offer. A false
/// entry does not become enabled merely because DNS advertised it.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct HttpsAlpnSupport {
    pub http1: bool,
    pub http2: bool,
    pub http3: bool,
}

/// Parameters for a single HTTPS ServiceMode record, not a route decision.
/// Offer iterators describe an admitted transport's ClientHello ALPN list.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct HttpsServiceProtocols {
    port: u16,
    offers: HttpsAlpnSupport,
}

impl HttpsServiceProtocols {
    pub const fn port(&self) -> u16 {
        self.port
    }

    pub fn tcp_alpn(&self) -> impl Iterator<Item = &'static [u8]> {
        [
            self.offers.http2.then_some(b"h2".as_slice()),
            self.offers.http1.then_some(b"http/1.1".as_slice()),
        ]
        .into_iter()
        .flatten()
    }

    pub fn quic_alpn(&self) -> impl Iterator<Item = &'static [u8]> {
        self.offers.http3.then_some(b"h3".as_slice()).into_iter()
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum HttpsServiceProtocolError {
    AliasMode,
    UnsupportedMandatoryKey,
    /// The record advertises ECH but no ECH-capable handshake is wired in.
    /// The caller must not treat this as an absent HTTPS record.
    EchUnavailable,
    InvalidPort,
    NoSupportedTransport,
}

/// Wire data only. A valid record neither authorizes a route nor proves trust.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ServiceBinding<'a> {
    priority: u16,
    target: &'a [u8],
    params: &'a [u8],
}

impl<'a> ServiceBinding<'a> {
    pub fn parse(wire: &'a [u8]) -> Result<Self, ServiceBindingError> {
        use ServiceBindingError::{Limit, Malformed};

        if wire.len() > MAX_RDATA {
            return Err(Limit);
        }
        let priority = read_u16(wire).ok_or(Malformed)?;
        let data = &wire[2..];
        let mut offset = 0;
        loop {
            let len = usize::from(*data.get(offset).ok_or(Malformed)?);
            if len > 63 {
                return Err(Malformed);
            }
            offset += 1 + len;
            if offset > MAX_TARGET_WIRE_BYTES {
                return Err(Limit);
            }
            if offset > data.len() {
                return Err(Malformed);
            }
            if len == 0 {
                break;
            }
        }

        let binding = Self {
            priority,
            target: &data[..offset],
            params: &data[offset..],
        };
        let mut remaining = binding.params;
        let mut previous = None;
        let mut count = 0;
        while !remaining.is_empty() {
            count += 1;
            if count > MAX_PARAMS {
                return Err(Limit);
            }
            let (key, value, rest) = split_param(remaining).ok_or(Malformed)?;
            if previous.is_some_and(|last| last >= key) || key == u16::MAX {
                return Err(Malformed);
            }
            if binding.mode() == ServiceBindingMode::Service && !valid_param(key, value) {
                return Err(Malformed);
            }
            remaining = rest;
            previous = Some(key);
        }

        if let Some(mandatory) = binding.parameter(MANDATORY) {
            if key_list(mandatory).any(|key| binding.parameter(key).is_none()) {
                return Err(Malformed);
            }
        }
        if binding.parameter(NO_DEFAULT_ALPN).is_some() && binding.parameter(ALPN).is_none() {
            return Err(Malformed);
        }
        Ok(binding)
    }

    pub const fn priority(&self) -> u16 {
        self.priority
    }

    pub const fn mode(&self) -> ServiceBindingMode {
        if self.priority == 0 {
            ServiceBindingMode::Alias
        } else {
            ServiceBindingMode::Service
        }
    }

    /// The wire-format root maps to the owner name in ServiceMode.
    /// In AliasMode this instead signals that the service is unavailable.
    pub fn target_is_root(&self) -> bool {
        self.target == [0]
    }

    pub fn target_labels(&self) -> impl Iterator<Item = &'a [u8]> {
        let mut rest = self.target;
        core::iter::from_fn(move || {
            let length = usize::from(*rest.first()?);
            if length == 0 {
                return None;
            }
            let (label, tail) = rest[1..].split_at(length);
            rest = tail;
            Some(label)
        })
    }

    /// AliasMode never supplies service parameters to connection policy.
    pub fn parameter(&self, key: u16) -> Option<&'a [u8]> {
        if self.mode() == ServiceBindingMode::Alias {
            return None;
        }
        let mut rest = self.params;
        while let Some((found, value, tail)) = split_param(rest) {
            if found == key {
                return Some(value);
            }
            if found > key {
                return None;
            }
            rest = tail;
        }
        None
    }

    pub fn alpn(&self) -> impl Iterator<Item = &'a [u8]> {
        alpns(self.parameter(ALPN).unwrap_or_default())
    }

    /// Interprets ALPN and the port for one HTTPS ServiceMode record
    /// following RFC 9460 sections 7.1 and 9.2. It does not read address
    /// hints, authorize a destination, implement ECH, or decide fallback.
    ///
    /// Pass the original HTTPS origin's port. The returned port describes
    /// the proposed connection only; it does not change the origin.
    pub fn https_service_protocols(
        &self,
        origin_port: u16,
        supported: HttpsAlpnSupport,
    ) -> Result<HttpsServiceProtocols, HttpsServiceProtocolError> {
        self.https_protocols(origin_port, supported, &[ALPN, NO_DEFAULT_ALPN, PORT])
    }

    pub(crate) fn https_protocols(
        &self,
        origin_port: u16,
        supported: HttpsAlpnSupport,
        supported_keys: &[u16],
    ) -> Result<HttpsServiceProtocols, HttpsServiceProtocolError> {
        use HttpsServiceProtocolError::*;

        if self.mode() == ServiceBindingMode::Alias {
            return Err(AliasMode);
        }
        if self.parameter(ECH).is_some() {
            return Err(EchUnavailable);
        }
        if !self.supports_mandatory_keys(supported_keys) {
            return Err(UnsupportedMandatoryKey);
        }

        let port = self.parameter(PORT).and_then(read_u16).unwrap_or(origin_port);
        if origin_port == 0 || port == 0 {
            return Err(InvalidPort);
        }

        let admits_tcp = (supported.http1 && self.parameter(NO_DEFAULT_ALPN).is_none())
            || self.alpn().any(|id| match id {
                b"http/1.1" => supported.http1,
                b"h2" => supported.http2,
                _ => false,
            });
        let admits_quic = supported.http3 && self.alpn().any(|id| id == b"h3");
        if !admits_tcp && !admits_quic {
            return Err(NoSupportedTransport);
        }

        // The intersection admits a transport. Within that transport RFC 9460
        // calls for offering all supported ALPNs, not just the intersection.
        Ok(HttpsServiceProtocols {
            port,
            offers: HttpsAlpnSupport {
                http1: admits_tcp && supported.http1,
                http2: admits_tcp && supported.http2,
                http3: admits_quic,
            },
        })
    }

    /// Only supply keys the caller can actually honor. In particular an
    /// opaque ECH parameter is not evidence that ECH is implemented.
    pub fn supports_mandatory_keys(&self, supported: &[u16]) -> bool {
        self.parameter(MANDATORY)
            .is_none_or(|wire| key_list(wire).all(|key| supported.contains(&key)))
    }
}

fn key_list(wire: &[u8]) -> impl Iterator<Item = u16> + '_ {
    wire.chunks_exact(2)
        .map(|key| u16::from_be_bytes([key[0], key[1]]))
}

fn read_u16(wire: &[u8]) -> Option<u16> {
    Some(u16::from_be_bytes(wire.get(..2)?.try_into().ok()?))
}

fn split_param(wire: &[u8]) -> Option<(u16, &[u8], &[u8])> {
    let key = read_u16(wire)?;
    let len = usize::from(read_u16(wire.get(2..)?)?);
    let (value, rest) = wire.get(4..)?.split_at_checked(len)?;
    Some((key, value, rest))
}

fn alpns(mut wire: &[u8]) -> impl Iterator<Item = &'_ [u8]> {
    core::iter::from_fn(move || {
        let (&len, tail) = wire.split_first()?;
        let (id, rest) = tail.split_at_checked(usize::from(len))?;
        wire = rest;
        Some(id)
    })
}

fn valid_param(key: u16, value: &[u8]) -> bool {
    match key {
        MANDATORY => {
            let mut previous = 0;
            !value.is_empty()
                && value.len().is_multiple_of(2)
                && key_list(value).all(|key| {
                    let ordered = previous < key;
                    previous = key;
                    ordered
                })
        }
        ALPN => {
            let mut bytes = 0;
            !value.is_empty()
                && alpns(value).all(|id| {
                    bytes += 1 + id.len();
                    !id.is_empty()
                })
                && bytes == value.len()
        }
        NO_DEFAULT_ALPN => value.is_empty(),
        PORT => value.len() == 2,
        IPV4_HINT => !value.is_empty() && value.len().is_multiple_of(4),
        IPV6_HINT => !value.is_empty() && value.len().is_multiple_of(16),
        // No interpretation here. An ECH-capable backend must validate the
        // parameter format under its own version and privacy policy.
        _ => true,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const ALL_HTTP: HttpsAlpnSupport = HttpsAlpnSupport {
        http1: true,
        http2: true,
        http3: true,
    };

    #[test]
    fn service_protocols_distinguish_transport_and_handshake_offer() {
        let wire = [
            0, 1, 0, 0, 1, 0, 3, 2, b'h', b'3', // h3 plus HTTPS default ALPN
            0, 3, 0, 2, 0x20, 0xfb, // alternative port
        ];
        let record = ServiceBinding::parse(&wire).unwrap();
        let protocols = record.https_service_protocols(443, ALL_HTTP).unwrap();
        assert!(protocols.tcp_alpn().eq([b"h2".as_slice(), b"http/1.1"]));
        assert!(protocols.quic_alpn().eq([b"h3".as_slice()]));
        assert_eq!(protocols.port(), 8443);

        let protocols = record
            .https_service_protocols(443, HttpsAlpnSupport { http1: false, ..ALL_HTTP })
            .unwrap();
        assert_eq!(protocols.tcp_alpn().count(), 0);
        assert!(protocols.quic_alpn().eq([b"h3".as_slice()]));
    }

    #[test]
    fn service_protocols_never_invent_tcp_for_explicit_h3_only() {
        let wire = [0, 1, 0, 0, 1, 0, 3, 2, b'h', b'3', 0, 2, 0, 0];
        let record = ServiceBinding::parse(&wire).unwrap();
        let protocols = record.https_service_protocols(9443, ALL_HTTP).unwrap();
        assert_eq!(protocols.tcp_alpn().count(), 0);
        assert!(protocols.quic_alpn().eq([b"h3".as_slice()]));
        assert_eq!(protocols.port(), 9443);
        assert_eq!(
            record.https_service_protocols(443, HttpsAlpnSupport { http3: false, ..ALL_HTTP }),
            Err(HttpsServiceProtocolError::NoSupportedTransport)
        );
    }

    #[test]
    fn service_protocols_report_ech_and_unhandled_mandatory_keys_separately() {
        let ech = [0, 1, 0, 0, 5, 0, 2, 0, 0];
        let mandatory_hint = [
            0, 1, 0, 0, 0, 0, 2, 0, 4, // IPv4 hint required
            0, 4, 0, 4, 192, 0, 2, 1,
        ];
        for (wire, expected) in [
            (ech.as_slice(), HttpsServiceProtocolError::EchUnavailable),
            (
                mandatory_hint.as_slice(),
                HttpsServiceProtocolError::UnsupportedMandatoryKey,
            ),
        ] {
            let record = ServiceBinding::parse(wire).unwrap();
            assert_eq!(record.https_service_protocols(443, ALL_HTTP), Err(expected));
        }
    }

    #[test]
    fn service_protocols_reject_alias_zero_port_and_unsupported_only_alpn() {
        for (wire, origin_port, expected) in [
            (&[0, 0, 0][..], 443, HttpsServiceProtocolError::AliasMode),
            (&[0, 1, 0][..], 0, HttpsServiceProtocolError::InvalidPort),
            (
                &[0, 1, 0, 0, 3, 0, 2, 0, 0][..],
                443,
                HttpsServiceProtocolError::InvalidPort,
            ),
            (
                &[0, 1, 0, 0, 1, 0, 5, 4, b'h', b'3', b'-', b'x', 0, 2, 0, 0][..],
                443,
                HttpsServiceProtocolError::NoSupportedTransport,
            ),
        ] {
            assert_eq!(
                ServiceBinding::parse(wire).unwrap().https_service_protocols(origin_port, ALL_HTTP),
                Err(expected)
            );
        }
    }

    #[test]
    fn service_mode_reads_alpn_priority_and_alt_port() {
        let wire = [
            0, 2, 3, b's', b'v', b'c', 0, // priority and target
            0, 0, 0, 4, 0, 1, 0, 3, // mandatory alpn and port
            0, 1, 0, 6, 2, b'h', b'3', 2, b'h', b'2', 0, 2, 0, 0, // no default ALPN
            0, 3, 0, 2, 0x20, 0xfb, // 8443
            0, 4, 0, 4, 192, 0, 2, 10, // advisory IPv4
        ];
        let record = ServiceBinding::parse(&wire).unwrap();
        assert_eq!(record.priority(), 2);
        assert!(record.target_labels().eq([b"svc".as_slice()]));
        assert!(record.alpn().eq([b"h3".as_slice(), b"h2".as_slice()]));
        assert_eq!(record.parameter(PORT), Some([0x20, 0xfb].as_slice()));
        assert!(record.supports_mandatory_keys(&[ALPN, PORT]));
        assert!(!record.supports_mandatory_keys(&[ALPN]));
    }

    #[test]
    fn mandatory_ech_is_opaque_and_is_not_implicitly_supported() {
        let record =
            ServiceBinding::parse(&[0, 1, 0, 0, 0, 0, 2, 0, 5, 0, 5, 0, 3, 0, 1, 2]).unwrap();
        assert!(record.target_is_root());
        assert_eq!(record.parameter(ECH), Some([0, 1, 2].as_slice()));
        assert!(!record.supports_mandatory_keys(&[ALPN, PORT]));
    }

    #[test]
    fn alias_mode_treats_root_as_a_signal_and_does_not_use_params() {
        let record = ServiceBinding::parse(&[0, 0, 0, 0, 3, 0, 2, 0, 80]).unwrap();
        assert!(record.target_is_root());
        assert_eq!(record.mode(), ServiceBindingMode::Alias);
        assert_eq!(record.parameter(PORT), None);
    }

    #[test]
    fn rejects_truncated_noncanonical_or_inconsistent_records() {
        for invalid in [
            &[0, 1, 0xc0, 0][..],                  // compressed target
            &[0, 1, 3, b'a', 0],                   // truncated target
            &[0, 1, 0, 0, 1, 0, 3, 4, b'h', b'2'], // truncated ALPN token
            &[0, 1, 0, 0, 1, 0, 1, 0],             // empty ALPN token
            &[0, 1, 0, 0, 2, 0, 0],                // no-default without ALPN
            &[0, 1, 0, 0, 0, 0, 2, 0, 5],          // missing mandatory param
            &[0, 1, 0, 0, 0, 0, 2, 0, 0],          // mandatory names itself
            &[0, 1, 0, 0, 4, 0, 0],                // no address bytes
            &[0, 1, 0, 0, 7, 0, 0, 0, 7, 0, 0],    // duplicate key
            &[0, 1, 0, 0, 8, 0, 0, 0, 7, 0, 0],    // descending keys
        ] {
            assert_eq!(
                ServiceBinding::parse(invalid),
                Err(ServiceBindingError::Malformed),
                "{invalid:?}"
            );
        }
    }

    #[test]
    fn storage_limits_are_explicit() {
        assert_eq!(
            ServiceBinding::parse(&[0; MAX_RDATA + 1]),
            Err(ServiceBindingError::Limit)
        );
        let mut wire = [0; 3 + 4 * (MAX_PARAMS + 1)];
        wire[1] = 1;
        for (i, field) in wire[3..].chunks_exact_mut(4).enumerate() {
            field[..2].copy_from_slice(&(100 + i as u16).to_be_bytes());
        }
        assert_eq!(
            ServiceBinding::parse(&wire),
            Err(ServiceBindingError::Limit)
        );
    }
}
