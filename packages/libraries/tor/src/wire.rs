//! Framing for Tor link versions 4 and 5.
//! https://spec.torproject.org/tor-spec/relay-cells.html

pub mod auth_challenge;
pub mod cell;
pub mod certs;
pub mod netinfo;
pub mod padding_negotiate;
pub mod padding_negotiate_frame;
pub mod versions;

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
