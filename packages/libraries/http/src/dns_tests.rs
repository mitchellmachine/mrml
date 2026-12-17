use super::*;
use crate::service_binding::ServiceBindingMode;

fn question(kind: RecordType) -> DnsQuestion {
    DnsQuestion::new("Origin.Example.", kind).unwrap()
}

fn response(question: &DnsQuestion, flags: u16, counts: [u8; 3]) -> Vector<u8> {
    let mut wire = [0; HEADER_LEN + MAX_NAME + 4];
    let end = question.encode(&mut wire);
    wire[2..4].copy_from_slice(&flags.to_be_bytes());
    wire[7] = counts[0];
    wire[9] = counts[1];
    wire[11] = counts[2];
    let mut out = Vector::new();
    out.try_extend_from_slice(&wire[..end]).unwrap();
    out
}

fn add_rr(packet: &mut Vector<u8>, owner: &[u8], kind: u16, data: &[u8]) {
    add_rr_with_ttl(packet, owner, kind, data, 60);
}

fn add_rr_with_ttl(packet: &mut Vector<u8>, owner: &[u8], kind: u16, data: &[u8], ttl: u32) {
    packet.try_extend_from_slice(owner).unwrap();
    packet.try_extend_from_slice(&kind.to_be_bytes()).unwrap();
    packet.try_extend_from_slice(&[0, 1]).unwrap();
    packet.try_extend_from_slice(&ttl.to_be_bytes()).unwrap();
    packet
        .try_extend_from_slice(&(data.len() as u16).to_be_bytes())
        .unwrap();
    packet.try_extend_from_slice(data).unwrap();
}

pub(crate) fn reply_from_answers(question: &DnsQuestion, records: &[&[u8]]) -> DnsReply {
    DnsReply::parse(question, wire_reply_from_answers(question, records)).unwrap()
}

pub(crate) fn reply_from_answers_with_ttl(
    question: &DnsQuestion,
    records: &[&[u8]],
    ttl: u32,
) -> DnsReply {
    let answer_count = u8::try_from(records.len()).unwrap();
    let mut packet = response(question, 0x8180, [answer_count, 0, 0]);
    for record in records {
        add_rr_with_ttl(&mut packet, &[0xc0, 12], question.record_type() as u16, record, ttl);
    }
    DnsReply::parse(question, packet).unwrap()
}

pub(crate) fn reply_from_cname_and_answer(
    question: &DnsQuestion,
    canonical: &DnsName,
    record: &[u8],
) -> DnsReply {
    let mut packet = response(question, 0x8180, [2, 0, 0]);
    add_rr(&mut packet, &[0xc0, 12], CNAME, canonical.wire());
    add_rr(
        &mut packet,
        canonical.wire(),
        question.record_type() as u16,
        record,
    );
    DnsReply::parse(question, packet).unwrap()
}

pub(super) fn wire_reply_from_answers(question: &DnsQuestion, records: &[&[u8]]) -> Vector<u8> {
    let answer_count = u8::try_from(records.len()).unwrap();
    let mut packet = response(question, 0x8180, [answer_count, 0, 0]);
    for record in records {
        add_rr(&mut packet, &[0xc0, 12], question.record_type() as u16, record);
    }
    packet
}

pub(super) fn authoritative_example_nxdomain(question: &DnsQuestion) -> DnsReply {
    let mut packet = response(question, 0x8403, [0, 1, 0]); // AA and NXDOMAIN.
    // example. SOA ns.example. hostmaster.example. 1 3600 600 86400 60
    let soa = b"\x02ns\x07example\0\x0ahostmaster\x07example\0\
                \0\0\0\x01\0\0\x0e\x10\0\0\x02\x58\0\x01\x51\x80\0\0\0\x3c";
    add_rr(&mut packet, b"\x07example\0", 6, soa);
    DnsReply::parse(question, packet).unwrap()
}

#[test]
fn serializes_exact_absolute_question_and_https_port_prefix() {
    let q = question(RecordType::Aaaa);
    let mut wire = [0; HEADER_LEN + MAX_NAME + 4];
    let end = q.encode(&mut wire);
    assert_eq!(
        &wire[..end],
        b"\0\0\x01\0\0\x01\0\0\0\0\0\0\x06origin\x07example\0\0\x1c\0\x01"
    );
    let origin = Url::parse("https://example.org:8443/a").unwrap();
    let q = DnsQuestion::for_https_origin(&origin).unwrap();
    assert_eq!(q.name.wire(), b"\x05_8443\x06_https\x07example\x03org\0");
    assert_eq!(q.record_type, RecordType::Https);
    let origin = Url::parse("https://example.org/").unwrap();
    assert_eq!(
        DnsQuestion::for_https_origin(&origin).unwrap().name.wire(),
        b"\x07example\x03org\0"
    );
    for malformed in ["a..b", "a..", ".a", "a b", "é.ca", "a\0b", ""] {
        assert_eq!(DnsName::parse(malformed), Err(DnsError::InvalidName));
    }
}

#[test]
fn matches_compressed_cname_and_never_returns_additional_addresses() {
    let q = question(RecordType::A);
    let mut packet = response(&q, 0x8180, [3, 0, 1]);
    let alias = b"\x04Edge\xc0\x13";
    add_rr(&mut packet, &[0xc0, 0x0c], CNAME, alias);
    let edge = DnsName::parse("edge.example").unwrap();
    add_rr(&mut packet, edge.wire(), 1, &[192, 0, 2, 1]);
    add_rr(&mut packet, b"\x04skip\xc0\x13", 1, &[192, 0, 2, 2]);
    add_rr(&mut packet, edge.wire(), 1, &[192, 0, 2, 3]);
    let reply = DnsReply::parse(&q, packet).unwrap();
    assert_eq!(reply.canonical_name(), &edge);
    let mut answers = reply.records();
    assert_eq!(
        answers.next(),
        Some(DnsRecord::A(Ipv4Addr::new(192, 0, 2, 1)))
    );
    assert_eq!(answers.next(), None);
}

#[test]
fn decodes_aaaa_and_https_without_authorizing_endpoint() {
    let aaaa = question(RecordType::Aaaa);
    let mut packet = response(&aaaa, 0x8180, [1, 0, 0]);
    add_rr(
        &mut packet,
        &[0xc0, 0x0c],
        28,
        &Ipv6Addr::LOCALHOST.octets(),
    );
    let reply = DnsReply::parse(&aaaa, packet).unwrap();
    assert_eq!(
        reply.records().next(),
        Some(DnsRecord::Aaaa(Ipv6Addr::LOCALHOST))
    );

    let https = question(RecordType::Https);
    let mut packet = response(&https, 0x8180, [1, 0, 0]);
    add_rr(
        &mut packet,
        &[0xc0, 0x0c],
        65,
        b"\0\x01\0\0\x01\0\x03\x02h3",
    );
    let reply = DnsReply::parse(&https, packet).unwrap();
    let Some(DnsRecord::Https(binding)) = reply.records().next() else {
        panic!("expected HTTPS record")
    };
    assert_eq!(binding.mode(), ServiceBindingMode::Service);
    assert_eq!(binding.alpn().next(), Some(&b"h3"[..]));
}

#[test]
fn distinguishes_empty_answers_from_failures() {
    let q = question(RecordType::A);
    let empty = DnsReply::parse(&q, response(&q, 0x8180, [0; 3])).unwrap();
    assert!(!empty.is_nxdomain());
    assert!(empty.records().next().is_none());
    let missing = DnsReply::parse(&q, response(&q, 0x8183, [0; 3])).unwrap();
    assert!(missing.is_nxdomain());
    assert!(matches!(
        DnsReply::parse(&q, response(&q, 0x8182, [0; 3])),
        Err(DnsError::DnsFailure(2))
    ));
    assert!(matches!(
        DnsReply::parse(&q, response(&q, 0x8380, [0; 3])),
        Err(DnsError::Truncated)
    ));
    assert!(matches!(
        DnsReply::parse(&q, response(&q, 0x8980, [0; 3])),
        Err(DnsError::MalformedReply)
    ));
}

#[test]
fn rejects_inconsistent_records_and_reply_shape() {
    let q = question(RecordType::Https);
    let mut packet = response(&q, 0x8180, [2, 0, 0]);
    add_rr(&mut packet, &[0xc0, 0x0c], 65, &[0, 2, 0]);
    add_rr(&mut packet, &[0xc0, 0x0c], 65, &[0, 1, 0xc0, 0x0c]);
    assert!(matches!(
        DnsReply::parse(&q, packet),
        Err(DnsError::MalformedReply)
    ));

    let q = question(RecordType::A);
    let another = question(RecordType::Aaaa);
    let packet = response(&another, 0x8180, [0; 3]);
    assert!(matches!(
        DnsReply::parse(&q, packet),
        Err(DnsError::QuestionMismatch)
    ));

    let mut packet = response(&q, 0x8180, [0; 3]);
    packet.try_push(0).unwrap();
    assert!(matches!(
        DnsReply::parse(&q, packet),
        Err(DnsError::MalformedReply)
    ));
}

#[test]
fn bounds_names_records_and_aliases() {
    let q = question(RecordType::A);
    let mut forward = response(&q, 0x8180, [1, 0, 0]);
    let pointer = forward.len() as u8;
    add_rr(&mut forward, &[0xc0, pointer], 1, &[192, 0, 2, 1]);
    assert!(matches!(
        DnsReply::parse(&q, forward),
        Err(DnsError::MalformedReply)
    ));

    let mut cycle = response(&q, 0x8180, [2, 0, 0]);
    let edge = b"\x04edge\xc0\x13";
    add_rr(&mut cycle, &[0xc0, 0x0c], CNAME, edge);
    add_rr(&mut cycle, edge, CNAME, &[0xc0, 0x0c]);
    assert!(matches!(DnsReply::parse(&q, cycle), Err(DnsError::Limit)));

    let excessive = response(&q, 0x8180, [255, 2, 0]);
    assert!(matches!(
        DnsReply::parse(&q, excessive),
        Err(DnsError::Limit)
    ));

    let label = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    let too_long = mrml_runtime::mrml_format!("{label}.{label}.{label}.{label}");
    assert_eq!(DnsName::parse(&too_long), Err(DnsError::Limit));
    let exact = &too_long[..253];
    assert_eq!(DnsName::parse(exact).unwrap().wire().len(), 255);
}

#[test]
fn validates_content_type_and_resolver_configuration() {
    let header = |name: &str, value: &str| crate::Header {
        name: name.into(),
        value: value.into(),
    };
    assert!(valid_response_headers(&[header(
        "Content-Type",
        "Application/DNS-Message"
    )]));
    assert!(!valid_response_headers(&[header(
        "Content-Type",
        "application/json"
    )]));
    assert!(!valid_response_headers(&[
        header("Content-Type", DNS_MEDIA_TYPE),
        header("content-type", DNS_MEDIA_TYPE),
    ]));
    assert!(!valid_response_headers(&[
        header("Content-Type", DNS_MEDIA_TYPE),
        header("content-encoding", "gzip"),
    ]));
    assert!(matches!(
        DohResolver::new(
            "https://localhost:444/dns-query",
            SocketAddr::from(([127, 0, 0, 1], 443))
        ),
        Err(HttpError::InvalidUrl)
    ));
}

#[test]
fn rejects_tcp_keepalive_over_quic() {
    let q = question(RecordType::A);
    let mut packet = response(&q, 0x8180, [0, 0, 1]);
    // An OPT record with a well-formed EDNS TCP Keepalive option.
    packet
        .try_extend_from_slice(&[0, 0, 41, 4, 208, 0, 0, 0, 0, 0, 6, 0, 11, 0, 2, 0, 7])
        .unwrap();
    assert!(DnsReply::parse(&q, packet.clone()).is_ok());
    assert!(matches!(
        DnsReply::parse_with_transport(&q, packet, true),
        Err(DnsError::MalformedReply)
    ));
}
