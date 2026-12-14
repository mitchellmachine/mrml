//! Framing for Tor link versions 4 and 5.
//! <https://spec.torproject.org/tor-spec/relay-cells.html>

pub mod auth_challenge;
pub mod cell;
pub mod cell_feed;
pub mod certs;
pub mod netinfo;
pub mod padding_negotiate;
pub mod padding_negotiate_frame;
pub mod versions;

#[cfg(test)]
mod link_replay;

const CELL_BODY_LEN: usize = 509;
pub const RELAY_BODY_LEN: usize = CELL_BODY_LEN;
pub const RELAY_HEADER_LEN: usize = 11;
pub const MAX_RELAY_DATA: usize = RELAY_BODY_LEN - RELAY_HEADER_LEN;

// Link versions 4 and 5 use a four-byte circuit ID. A channel-level
// variable cell must have a zero ID and consume the entire supplied frame.
fn channel_variable_body(cell: &[u8], command: u8) -> Option<&[u8]> {
    let [0, 0, 0, 0, kind, hi, lo, body @ ..] = cell else {
        return None;
    };
    let len = usize::from(u16::from_be_bytes([*hi, *lo]));
    (*kind == command && body.len() == len).then_some(body)
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct InvalidRelayBody;

/// An inner relay message. Decoding checks framing only. Authentication and
/// hop selection belong to the circuit owner before decoding received cells.
#[derive(Clone, Copy)]
pub struct RelayMessage<'a> {
    pub command: u8,
    pub stream: u16,
    pub data: &'a [u8],
}

impl<'a> RelayMessage<'a> {
    pub fn decode(body: &'a [u8; RELAY_BODY_LEN]) -> Result<Self, InvalidRelayBody> {
        if body[1..3] != [0, 0] {
            return Err(InvalidRelayBody);
        }
        let len = usize::from(u16::from_be_bytes([body[9], body[10]]));
        let data = body
            .get(RELAY_HEADER_LEN..RELAY_HEADER_LEN + len)
            .ok_or(InvalidRelayBody)?;
        Ok(Self {
            command: body[0],
            stream: u16::from_be_bytes([body[3], body[4]]),
            data,
        })
    }

    /// Prepare the body for the circuit owner's running digest and encryption.
    /// Padding, including where it is randomized, belongs to that owner.
    pub fn encode(self, body: &mut [u8; RELAY_BODY_LEN]) -> Result<(), InvalidRelayBody> {
        let len = self.data.len();
        if len > MAX_RELAY_DATA {
            return Err(InvalidRelayBody);
        }
        body[..RELAY_HEADER_LEN].fill(0);
        body[0] = self.command;
        body[3..5].copy_from_slice(&self.stream.to_be_bytes());
        body[9..11].copy_from_slice(&(len as u16).to_be_bytes());
        body[RELAY_HEADER_LEN..RELAY_HEADER_LEN + len].copy_from_slice(self.data);
        Ok(())
    }
}

#[cfg(test)]
mod responder_transcript {
    use super::{auth_challenge, cell::Framing, certs, netinfo, versions::Negotiated};
    use core::net::{IpAddr, Ipv4Addr, Ipv6Addr};

    #[test]
    fn inspects_responder_cells_after_v4_or_v5_versions() {
        // The certificate records have opaque synthetic payloads.
        let certs_frame = [
            0, 0, 0, 0, 129, 0, 12, 2, 4, 0, 2, 0x41, 0x42, 5, 0, 3, 0x51, 0x52, 0x53,
        ];
        let mut challenge_frame = [0x5a; 43];
        challenge_frame[..7].copy_from_slice(&[0, 0, 0, 0, 130, 0, 36]);
        challenge_frame[39..].copy_from_slice(&[0, 1, 0, 3]);

        let mut netinfo_frame = [0; 514];
        netinfo_frame[..18].copy_from_slice(&[
            0, 0, 0, 0, 8, 0x65, 0x53, 0xf1, 0, 4, 4, 192, 0, 2, 10, 1, 6, 16,
        ]);
        let sender = Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 9);
        netinfo_frame[18..34].copy_from_slice(&sender.octets());

        let v4 = [0, 0, 7, 0, 2, 0, 4];
        let v5 = [0, 0, 7, 0, 4, 0, 4, 0, 5];
        for (offer, version) in [(&v4[..], 4), (&v5[..], 5)] {
            let link = Negotiated::from_initial(offer).unwrap();
            assert_eq!(link.version(), version);

            let frame = link.inspect_cell(&certs_frame).unwrap();
            assert_eq!(
                (frame.circuit_id, frame.command, frame.framing),
                (0, 129, Framing::Variable),
            );
            let records = certs::select(&certs_frame).unwrap();
            assert_eq!(records.identity_to_signing, &[0x41, 0x42]);
            assert_eq!(records.signing_to_tls, &[0x51, 0x52, 0x53]);
            assert!(core::ptr::eq(
                records.identity_to_signing.as_ptr(),
                frame.body[4..].as_ptr(),
            ));

            let frame = link.inspect_cell(&challenge_frame).unwrap();
            assert_eq!(
                (frame.circuit_id, frame.command, frame.framing),
                (0, 130, Framing::Variable),
            );
            let challenge = auth_challenge::inspect(&challenge_frame).unwrap();
            assert_eq!(challenge.challenge, &[0x5a; 32]);
            assert!(core::ptr::eq(
                challenge.challenge.as_ptr(),
                frame.body.as_ptr(),
            ));
            assert!(challenge.methods().eq([3]));

            let frame = link.inspect_cell(&netinfo_frame).unwrap();
            assert_eq!(
                (frame.circuit_id, frame.command, frame.framing),
                (0, 8, Framing::Fixed),
            );
            let info = netinfo::inspect(&netinfo_frame).unwrap();
            assert_eq!(info.timestamp, 0x6553_f100);
            assert_eq!(
                info.other_address,
                Some(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10))),
            );
            assert!(info.my_addresses().eq([IpAddr::V6(sender)]));
        }
    }
}
