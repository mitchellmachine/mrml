#![no_std]
#![forbid(unsafe_code)]
//! Dormant consumer of public update metadata.
//! Transport requires an owner-issued stream and a reviewed TLS request entry point.

use mrml_kernel::{Capability, CapabilitySpace, ObjectId};

#[cfg(test)]
use mrml_kernel::Rights;

mod intake;
pub use intake::{ReadError, TorMetadataService};

#[cfg(any(windows, target_os = "linux"))]
pub mod handoff;
#[cfg(any(windows, target_os = "linux"))]
pub mod hosted {
    pub use super::intake::response::{body_length, response_body};
}

#[cfg(test)]
#[test]
fn read_only_intake_checks_endpoint_before_parsing() {
    let service = TorMetadataService::new(ObjectId(1));
    let mut caps = CapabilitySpace::<2>::new();
    let read = caps.insert(ObjectId(1), Rights::READ).unwrap();
    let other = caps.insert(ObjectId(2), Rights::READ).unwrap();
    let frame = b"HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\nabc";
    assert_eq!(service.parse_release_response(&caps, read, frame), Ok(b"abc".as_slice()));
    assert_eq!(service.parse_release_response(&caps, read, &frame[..frame.len() - 1]), Err(ReadError::InvalidFrame));
    assert_eq!(service.parse_release_response(&caps, other, frame), Err(ReadError::Denied));
    assert_eq!(service.parse_release_response(&caps, other, b""), Err(ReadError::Denied));
}

#[cfg(all(test, any(windows, target_os = "linux")))]
#[test]
fn native_and_hosted_metadata_intake_agree_on_framing_and_version_boundaries() {
    extern crate std;
    use mrml_package_format::{ONLINE_STATEMENT_PREFIX, StatementError, UnverifiedUpdateStatement};

    let service = TorMetadataService::new(ObjectId(1));
    let mut caps = CapabilitySpace::<1>::new();
    let read = caps.insert(ObjectId(1), Rights::READ).unwrap();
    let check = |wire: &[u8]| {
        let native = service.parse_release_response(&caps, read, wire);
        assert_eq!(native, hosted::response_body(wire));
        native.map(<[u8]>::len)
    };
    let frame = b"HTTP/1.1 200 OK\r\ncontent-length: 4\r\n\r\nbody";
    assert_eq!(check(frame), Ok(4));
    for cut in 0..frame.len() {
        assert_eq!(check(&frame[..cut]), Err(ReadError::InvalidFrame));
    }
    let mut unknown_http = *frame;
    unknown_http[7] = b'9';
    assert_eq!(check(&unknown_http), Err(ReadError::InvalidFrame));
    assert_eq!(check(&[b'a'; 8192]), Err(ReadError::TooLarge));

    // Both framing paths leave statement semantics to the canonical parser.
    // A recognized version reaches release validation; an unknown version
    // is rejected earlier even when all other fields are identical.
    let mut statement = ONLINE_STATEMENT_PREFIX.to_vec();
    statement.extend_from_slice(b"\x06stable");
    statement.extend_from_slice(&1u64.to_le_bytes());
    statement.extend_from_slice(&[0; 64]);
    statement.extend_from_slice(&1u64.to_le_bytes());
    statement.extend_from_slice(&2u64.to_le_bytes());
    statement.extend_from_slice(&0u16.to_le_bytes());
    let mut unknown_statement = statement.clone();
    unknown_statement[ONLINE_STATEMENT_PREFIX.len() - 2] = 2;
    for (body, expected) in [
        (statement, StatementError::Release),
        (unknown_statement, StatementError::Format),
    ] {
        let mut wire = std::format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n", body.len()).into_bytes();
        wire.extend_from_slice(&body);
        let native = service.parse_release_response(&caps, read, &wire).unwrap();
        let hosted = hosted::response_body(&wire).unwrap();
        assert_eq!(native, body.as_slice());
        for framed in [native, hosted] {
            assert_eq!(
                UnverifiedUpdateStatement::parse(framed, b"stable", &[], &[0; 64]).unwrap_err(),
                expected,
            );
        }
    }
}
