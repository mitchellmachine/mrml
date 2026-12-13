//! Receiving interface for an owner-installed, fixed-peer packet binding.

use core::num::NonZeroU64;

use mrml_network_lease::guest::Peer;

use super::DispatchError;

const MAX_HEADER: usize = 32;
const MAX_DATA: usize = 1500;
pub const WIRE_VERSION: u8 = 1;
const SEND: u8 = 1;
const RETIRE: u8 = 2;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Delivery {
    pub generation: NonZeroU64,
    pub sequence: NonZeroU64,
}

/// A route-bound adapter supplied once by verified startup. Implementations
/// validate the exact Network incarnation against kernel-installed custody.
/// On retirement the adapter must match the two fields against an already
/// consumed authenticated kernel envelope and retire through the kernel.
pub trait InstalledPacketIo {
    fn authorizes(&self, network: Peer, peer: Peer) -> bool;
    /// The issuer must verify that this packet adapter was lent by the same
    /// registration that established the exact stream selection. A packet-only
    /// adapter does not authorize a joint startup.
    fn authorizes_startup(
        &self,
        _routes: &super::startup::InstalledRoutes,
        _binding: mrml_network_lease::guest::Binding,
    ) -> bool {
        false
    }
    fn send(&mut self, bytes: &[u8], header_length: usize) -> Option<Delivery>;
    fn retire(&mut self, delivery: Delivery) -> bool;
}

pub struct PacketPort<I> {
    io: I,
    pending: Option<Delivery>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PacketReply {
    Sent(Delivery),
    Retired,
    Refused,
}

impl<I: InstalledPacketIo> PacketPort<I> {
    /// The runtime supplies the incarnation separately from the one-use offer.
    /// An absent or invalid offer leaves the packet path closed.
    pub fn take_installed(network: Peer, peer: Peer, offer: &mut Option<I>) -> Option<Self> {
        if network == peer || !offer.as_ref()?.authorizes(network, peer) {
            return None;
        }
        Some(Self {
            io: offer.take()?,
            pending: None,
        })
    }

    pub(super) fn has_pending_delivery(&self) -> bool {
        self.pending.is_some()
    }

    pub(super) fn into_io(self) -> I {
        self.io
    }

    /// Called by the native request boundary for the already installed route.
    /// The compact operation frame carries neither a route nor a recipient.
    pub fn dispatch(&mut self, frame: &[u8]) -> Result<PacketReply, DispatchError> {
        self.dispatch_while(frame, || true)
    }

    pub(super) fn dispatch_while(
        &mut self,
        frame: &[u8],
        may_send: impl FnOnce() -> bool,
    ) -> Result<PacketReply, DispatchError> {
        let ([version, opcode], rest) = frame
            .split_first_chunk::<2>()
            .ok_or(DispatchError::InvalidFrame)?;
        if *version != WIRE_VERSION {
            return Err(DispatchError::InvalidFrame);
        }
        match *opcode {
            SEND => {
                let (&header_length, bytes) =
                    rest.split_first().ok_or(DispatchError::InvalidFrame)?;
                let header_length = usize::from(header_length);
                if header_length > MAX_HEADER
                    || !matches!(bytes.len().checked_sub(header_length), Some(0..=MAX_DATA))
                {
                    return Err(DispatchError::InvalidFrame);
                }
                if self.pending.is_some() || !may_send() {
                    return Ok(PacketReply::Refused);
                }
                self.pending = self.io.send(bytes, header_length);
                Ok(self.pending.map_or(PacketReply::Refused, PacketReply::Sent))
            }
            RETIRE => {
                let [generation, sequence] = rest.as_chunks::<8>().0 else {
                    return Err(DispatchError::InvalidFrame);
                };
                if rest.len() != 16 {
                    return Err(DispatchError::InvalidFrame);
                }
                let decode = |value: &[u8; 8]| {
                    NonZeroU64::new(u64::from_le_bytes(*value)).ok_or(DispatchError::InvalidFrame)
                };
                let delivery = Delivery {
                    generation: decode(generation)?,
                    sequence: decode(sequence)?,
                };
                if self.pending != Some(delivery) || !self.io.retire(delivery) {
                    return Ok(PacketReply::Refused);
                }
                self.pending = None;
                Ok(PacketReply::Retired)
            }
            _ => Err(DispatchError::InvalidFrame),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Fixture {
        peer: Peer,
        counterpart: Peer,
        pending: bool,
    }

    // Decoder tests use inert buffers only. Kernel custody and exact
    // retirement are exercised separately by the kernel dispatcher test.
    impl InstalledPacketIo for Fixture {
        fn authorizes(&self, network: Peer, peer: Peer) -> bool {
            self.peer == network && self.counterpart == peer
        }

        fn send(&mut self, bytes: &[u8], header_length: usize) -> Option<Delivery> {
            assert_eq!((bytes, header_length), (&b"hp"[..], 1));
            if self.pending {
                return None;
            }
            self.pending = true;
            Some(delivery())
        }

        fn retire(&mut self, key: Delivery) -> bool {
            if !self.pending || key != delivery() {
                return false;
            }
            self.pending = false;
            true
        }
    }

    fn delivery() -> Delivery {
        Delivery {
            generation: NonZeroU64::new(1).unwrap(),
            sequence: NonZeroU64::new(2).unwrap(),
        }
    }

    #[test]
    fn packet_request_requires_installed_offer_and_exact_retirement() {
        let peer = Peer::from_task_token(0x1_0000_0001).unwrap();
        let unrelated = Peer::from_task_token(0x1_0000_0002).unwrap();
        let mut offer = None::<Fixture>;
        assert!(PacketPort::take_installed(peer, unrelated, &mut offer).is_none());
        offer = Some(Fixture {
            peer,
            counterpart: unrelated,
            pending: false,
        });
        assert!(PacketPort::take_installed(unrelated, peer, &mut offer).is_none());
        let mut port = PacketPort::take_installed(peer, unrelated, &mut offer).unwrap();
        assert!(offer.is_none());
        assert_eq!(
            port.dispatch(&[WIRE_VERSION, SEND, 33]),
            Err(DispatchError::InvalidFrame)
        );
        assert_eq!(
            port.dispatch(&[WIRE_VERSION, 3, 0]),
            Err(DispatchError::InvalidFrame)
        );
        let send = [WIRE_VERSION, SEND, 1, b'h', b'p'];
        assert_eq!(port.dispatch(&send), Ok(PacketReply::Sent(delivery())));
        assert_eq!(port.dispatch(&send), Ok(PacketReply::Refused));
        let mut retire = [0; 19];
        retire[0] = WIRE_VERSION;
        retire[1] = RETIRE;
        retire[2] = 1;
        retire[10] = 3;
        assert_eq!(port.dispatch(&retire[..18]), Ok(PacketReply::Refused));
        retire[10] = 2;
        assert_eq!(port.dispatch(&retire), Err(DispatchError::InvalidFrame));
        assert_eq!(port.dispatch(&retire[..18]), Ok(PacketReply::Retired));
        assert_eq!(port.dispatch(&retire[..18]), Ok(PacketReply::Refused));
    }
}
