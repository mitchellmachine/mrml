//! Fixed legacy circuit SENDME accounting for one owner-authenticated hop.
//! <https://spec.torproject.org/tor-spec/flow-control.html>
//! Stream flow control and negotiated congestion control have separate state.

use crate::Error;
use crate::stream::connected_body;
use crate::wire::{MAX_RELAY_DATA, RelayMessage};
use core::{num::NonZeroU16, task::Poll};

const DATA: u8 = 2;
const END: u8 = 3;
const CONNECTED: u8 = 4;
const SENDME: u8 = 5;
const VERSION: u8 = 1;
const TAG_LEN: usize = 20;
const PAYLOAD_LEN: usize = 3 + TAG_LEN;
const WINDOW: usize = 1_000;
const INCREMENT: usize = 100;
const CHECKPOINTS: usize = WINDOW / INCREMENT;
const STREAM_WINDOW: usize = 500;
const STREAM_INCREMENT: usize = 50;
const STREAM_BACKLOG_LIMIT: usize = 10 * MAX_RELAY_DATA;

/// Encodes the version-1 legacy payload. The circuit owner originates this
/// message at StreamID zero with the full digest of the triggering DATA cell.
pub fn encode_v1(digest: &[u8; TAG_LEN]) -> [u8; PAYLOAD_LEN] {
    let mut payload = [0; PAYLOAD_LEN];
    payload[..3].copy_from_slice(&[VERSION, 0, TAG_LEN as u8]);
    payload[3..].copy_from_slice(digest);
    payload
}

fn digest_v1(payload: &[u8]) -> Option<&[u8; TAG_LEN]> {
    let ([version, hi, lo], data) = payload.split_first_chunk::<3>()?;
    if *version != VERSION
        || payload.len() > MAX_RELAY_DATA
        || usize::from(u16::from_be_bytes([*hi, *lo])) != data.len()
    {
        return None;
    }
    data.first_chunk::<TAG_LEN>()
}

struct DigestQueue {
    digests: [[u8; TAG_LEN]; CHECKPOINTS],
    head: usize,
    len: usize,
}

impl DigestQueue {
    const fn new() -> Self {
        Self {
            digests: [[0; TAG_LEN]; CHECKPOINTS],
            head: 0,
            len: 0,
        }
    }

    fn push(&mut self, digest: [u8; TAG_LEN]) {
        // Each entry accounts for one full outstanding increment.
        debug_assert!(self.len < CHECKPOINTS);
        self.digests[(self.head + self.len) % CHECKPOINTS] = digest;
        self.len += 1;
    }

    fn front(&self) -> Option<&[u8; TAG_LEN]> {
        (self.len != 0).then_some(&self.digests[self.head])
    }

    fn pop(&mut self) {
        debug_assert!(self.len != 0);
        self.digests[self.head] = [0; TAG_LEN];
        self.head = (self.head + 1) % CHECKPOINTS;
        self.len -= 1;
    }
}

/// The trusted owner adapter for one exact circuit and terminating hop.
/// Implementations keep send and receive transcripts in that same scope.
/// Constructing a flow window grants no admission to an adapter.
pub trait LegacySendmeHop {
    type Cell;

    /// Ready transfers one complete DATA cell to the owner's ordered send
    /// path and returns its full 20-byte forward rolling digest. Pending
    /// retains none of the offer and advances neither transcript nor credit.
    /// The owner supplies the required unpredictable DATA padding.
    fn poll_commit_data(&mut self, message: RelayMessage<'_>)
    -> Result<Poll<[u8; TAG_LEN]>, Error>;

    /// Validate the cell's circuit, selected hop and rolling relay digest
    /// before returning a message. The owner keeps channel and hop custody.
    fn authenticate_relay<'a>(
        &mut self,
        cell: &'a mut Self::Cell,
    ) -> Result<RelayMessage<'a>, Error>;
}

/// Package window for owners that selected legacy flow control with the
/// default 1,000-cell circuit window and authenticated 20-byte SENDMEs.
///
/// The same hop adapter commits data and authenticates acknowledgements.
/// Any failure stops accounting for this instance. The owner must retire
/// the circuit separately and obtain its own drain confirmation.
pub struct LegacyPackageWindow<H> {
    hop: H,
    remaining: usize,
    expected: DigestQueue,
    stopped: bool,
}

impl<H: LegacySendmeHop> LegacyPackageWindow<H> {
    pub const fn new(hop: H) -> Self {
        Self {
            hop,
            remaining: WINDOW,
            expected: DigestQueue::new(),
            stopped: false,
        }
    }

    pub fn available(&self) -> usize {
        if self.stopped { 0 } else { self.remaining }
    }

    /// Drive outbound DATA only. The owner sends control messages separately.
    pub fn poll_data(&mut self, message: RelayMessage<'_>) -> Result<Poll<()>, Error> {
        if self.stopped {
            return Err(Error::Cancelled);
        }
        if message.command != DATA || message.stream == 0 || message.data.len() > MAX_RELAY_DATA {
            return self.stop(Error::Protocol);
        }
        if self.remaining == 0 {
            return Ok(Poll::Pending);
        }
        match self.hop.poll_commit_data(message) {
            Ok(Poll::Pending) => Ok(Poll::Pending),
            Ok(Poll::Ready(digest)) => {
                self.remaining -= 1;
                if self.remaining % INCREMENT == 0 {
                    self.expected.push(digest);
                }
                Ok(Poll::Ready(()))
            }
            Err(error) => self.stop(error),
        }
    }

    /// Consume a circuit SENDME, or return the authenticated message for
    /// separate owner dispatch. A stream SENDME never adds circuit credit.
    pub fn receive<'a>(
        &mut self,
        cell: &'a mut H::Cell,
    ) -> Result<Option<RelayMessage<'a>>, Error> {
        if self.stopped {
            return Err(Error::Cancelled);
        }
        let message = match self.hop.authenticate_relay(cell) {
            Ok(message) => message,
            Err(error) => return self.stop(error),
        };
        if message.command != SENDME || message.stream != 0 {
            return Ok(Some(message));
        }
        let Some(digest) = digest_v1(message.data) else {
            return self.stop(Error::Protocol);
        };
        if !self
            .expected
            .front()
            .is_some_and(|expected| matches_digest(digest, expected))
        {
            return self.stop(Error::Protocol);
        }
        self.expected.pop();
        self.remaining += INCREMENT;
        Ok(None)
    }

    fn stop<T>(&mut self, error: Error) -> Result<T, Error> {
        self.stopped = true;
        Err(error)
    }
}

/// The same legacy hop owner also exposes completed receive checkpoints and
/// commits control cells to its ordered send path.
pub trait LegacyDeliveryHop: LegacySendmeHop {
    /// The full rolling digest immediately after the most recent successful
    /// `authenticate_relay` on this hop. The window snapshots this before
    /// asking the owner to authenticate another cell.
    fn received_digest(&self) -> [u8; TAG_LEN];

    /// Ready confirms handoff of the complete SENDME to this hop's
    /// ordered send path. Pending may retain partial progress under the owner.
    /// The next offer is byte-identical. Resume any retained encoding and
    /// report Ready once for the whole cell. The offer's borrow ends here.
    fn poll_commit_sendme(&mut self, message: RelayMessage<'_>) -> Result<Poll<()>, Error>;
}

/// Both default legacy circuit windows over the same authenticated hop.
/// Construct once for a circuit whose owner selected this version and mode.
/// The owner handles stream flow control and the circuit's fence and drain.
pub struct LegacyCircuitFlow<H> {
    package: LegacyPackageWindow<H>,
    deliver: usize,
    pending: DigestQueue,
    stream_delivery_bound: bool,
}

impl<H: LegacyDeliveryHop> LegacyCircuitFlow<H> {
    pub const fn new(hop: H) -> Self {
        Self {
            package: LegacyPackageWindow::new(hop),
            deliver: WINDOW,
            pending: DigestQueue::new(),
            stream_delivery_bound: false,
        }
    }

    pub fn package_credit(&self) -> usize {
        self.package.available()
    }

    pub fn deliver_credit(&self) -> usize {
        if self.package.stopped {
            0
        } else {
            self.deliver
        }
    }

    pub fn poll_data(&mut self, message: RelayMessage<'_>) -> Result<Poll<()>, Error> {
        self.package.poll_data(message)
    }

    /// Authenticate exactly once. Charge DATA accepted at this hop before
    /// returning it to stream dispatch. Other commands leave deliver credit
    /// alone, including circuit and stream SENDMEs.
    pub fn receive<'a>(
        &mut self,
        cell: &'a mut H::Cell,
    ) -> Result<Option<RelayMessage<'a>>, Error> {
        let message = self.package.receive(cell)?;
        if let Some(data) = message
            && data.command == DATA
        {
            if self.deliver == 0 || data.stream == 0 || data.data.len() > MAX_RELAY_DATA {
                return self.package.stop(Error::Protocol);
            }
            self.deliver -= 1;
            if self.deliver % INCREMENT == 0 {
                self.pending.push(self.package.hop.received_digest());
            }
        }
        Ok(message)
    }

    /// Offer the oldest circuit SENDME. Ready(true) confirms handoff and
    /// restores one increment. Ready(false) means nothing is due. Pending
    /// preserves the exact checkpoint and leaves credit unchanged.
    pub fn poll_sendme(&mut self) -> Result<Poll<bool>, Error> {
        if self.package.stopped {
            return Err(Error::Cancelled);
        }
        let Some(digest) = self.pending.front() else {
            return Ok(Poll::Ready(false));
        };
        let payload = encode_v1(digest);
        let message = RelayMessage {
            command: SENDME,
            stream: 0,
            data: &payload,
        };
        match self.package.hop.poll_commit_sendme(message) {
            Ok(Poll::Pending) => Ok(Poll::Pending),
            Ok(Poll::Ready(())) => {
                self.pending.pop();
                self.deliver += INCREMENT;
                Ok(Poll::Ready(true))
            }
            Err(error) => self.package.stop(error),
        }
    }

    /// Stop both windows immediately. A partial SENDME is still in the
    /// owner's custody until the transport's separate retirement completes.
    pub fn fence(&mut self) {
        self.package.stopped = true;
    }
}

/// Deliver credit for one locally selected, authenticated legacy stream.
/// The owner can release buffered bytes only after the local edge flushes
/// them. This receive-side prerequisite grants no stream package credit.
pub struct LegacyStreamDelivery<'h, H: LegacyDeliveryHop> {
    circuit: &'h mut LegacyCircuitFlow<H>,
    stream: NonZeroU16,
    deliver: usize,
    buffered: usize,
    offer: Option<SendmeOffer>,
}

#[derive(Clone, Copy)]
enum SendmeOffer {
    Circuit,
    Stream,
}

impl<'h, H: LegacyDeliveryHop> LegacyStreamDelivery<'h, H> {
    /// Bind to the owner-selected ID from its already sent BEGIN. The same
    /// hop that will receive DATA must authenticate the matching CONNECTED.
    /// The owner selects legacy flow control before calling this entry.
    pub fn on_connected(
        circuit: &'h mut LegacyCircuitFlow<H>,
        stream: NonZeroU16,
        cell: &mut H::Cell,
    ) -> Result<Self, Error> {
        if circuit.stream_delivery_bound {
            return circuit.package.stop(Error::Protocol);
        }
        let connected = circuit.receive(cell)?.is_some_and(|message| {
            message.command == CONNECTED
                && message.stream == stream.get()
                && connected_body(message.data)
        });
        if !connected {
            return circuit.package.stop(Error::Protocol);
        }
        circuit.stream_delivery_bound = true;
        Ok(Self {
            circuit,
            stream,
            deliver: STREAM_WINDOW,
            buffered: 0,
            offer: None,
        })
    }

    pub fn deliver_credit(&self) -> usize {
        if self.circuit.package.stopped {
            0
        } else {
            self.deliver
        }
    }

    pub fn circuit_deliver_credit(&self) -> usize {
        self.circuit.deliver_credit()
    }

    /// Authenticate through the circuit before accepting DATA for this stream.
    /// Any stream SENDME is unsolicited because this delivery adapter has no
    /// stream package window. Circuit SENDMEs stay with circuit accounting.
    pub fn receive<'a>(
        &mut self,
        cell: &'a mut H::Cell,
    ) -> Result<Option<RelayMessage<'a>>, Error> {
        let Some(message) = self.circuit.receive(cell)? else {
            return Ok(None);
        };
        if message.stream != self.stream.get() || message.command == SENDME {
            return self.circuit.package.stop(Error::Protocol);
        }
        match message.command {
            DATA => {
                if self.deliver == 0 {
                    return self.circuit.package.stop(Error::Protocol);
                }
                self.deliver -= 1;
                // A new grant starts below the backlog limit, and at most
                // one bounded window of DATA can extend that backlog.
                self.buffered += message.data.len();
            }
            END => self.fence(),
            _ => {}
        }
        Ok(Some(message))
    }

    /// Account for bytes actually flushed by the owner at the local edge.
    pub fn note_flushed(&mut self, bytes: usize) -> Result<(), Error> {
        if self.circuit.package.stopped {
            return Err(Error::Cancelled);
        }
        let Some(buffered) = self.buffered.checked_sub(bytes) else {
            return self.circuit.package.stop(Error::Protocol);
        };
        self.buffered = buffered;
        Ok(())
    }

    /// Offer one due SENDME. Resume a pending control cell before offering
    /// another. A complete handoff restores credit in that window alone.
    pub fn poll_sendme(&mut self) -> Result<Poll<bool>, Error> {
        if self.circuit.package.stopped {
            return Err(Error::Cancelled);
        }
        let offer = match self.offer {
            Some(offer) => offer,
            None if self.circuit.pending.front().is_some() => SendmeOffer::Circuit,
            None if self.deliver <= STREAM_WINDOW - STREAM_INCREMENT
                && self.buffered < STREAM_BACKLOG_LIMIT =>
            {
                SendmeOffer::Stream
            }
            None => return Ok(Poll::Ready(false)),
        };
        self.offer = Some(offer);
        let result = match offer {
            SendmeOffer::Circuit => self.circuit.poll_sendme(),
            SendmeOffer::Stream => {
                let message = RelayMessage {
                    command: SENDME,
                    stream: self.stream.get(),
                    data: &[],
                };
                match self.circuit.package.hop.poll_commit_sendme(message) {
                    Ok(Poll::Ready(())) => {
                        self.deliver += STREAM_INCREMENT;
                        Ok(Poll::Ready(true))
                    }
                    Ok(Poll::Pending) => Ok(Poll::Pending),
                    Err(error) => self.circuit.package.stop(error),
                }
            }
        };
        if matches!(result, Ok(Poll::Ready(_))) {
            self.offer = None;
        }
        result
    }

    /// Stop accounting. The transport owner still fences and drains its I/O.
    pub fn fence(&mut self) {
        self.circuit.fence();
    }
}

impl<H: LegacyDeliveryHop> Drop for LegacyStreamDelivery<'_, H> {
    fn drop(&mut self) {
        self.fence();
    }
}

fn matches_digest(left: &[u8; TAG_LEN], right: &[u8; TAG_LEN]) -> bool {
    left.iter()
        .zip(right)
        .fold(0, |diff, (a, b)| diff | (a ^ b))
        == 0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn checkpoint_queue_reuses_capacity_without_reordering_pending_digests() {
        let mut queue = DigestQueue::new();
        for index in 0..CHECKPOINTS {
            queue.push([index as u8; TAG_LEN]);
        }
        assert_eq!(queue.front(), Some(&[0; TAG_LEN]));
        queue.pop();
        queue.push([CHECKPOINTS as u8; TAG_LEN]);
        for index in 1..=CHECKPOINTS {
            assert_eq!(queue.front(), Some(&[index as u8; TAG_LEN]));
            queue.pop();
        }
        assert_eq!(queue.front(), None);
    }

    #[test]
    fn legacy_sendme_v1_checks_version_and_declared_bounds() {
        let digest = [0x23; TAG_LEN];
        let v1 = encode_v1(&digest);
        assert_eq!(&v1[..3], &[1, 0, 20]);
        assert_eq!(digest_v1(&v1), Some(&digest));

        let mut extra = [0; PAYLOAD_LEN + 1];
        extra[..PAYLOAD_LEN].copy_from_slice(&v1);
        extra[2] += 1;
        assert_eq!(digest_v1(&extra), Some(&digest));
        for invalid in [&[][..], &[0, 0, 0], &v1[..PAYLOAD_LEN - 1]] {
            assert_eq!(digest_v1(invalid), None);
        }
        let mut wrong = v1;
        wrong[0] = 2;
        assert_eq!(digest_v1(&wrong), None);
        wrong = v1;
        wrong[2] -= 1;
        assert_eq!(digest_v1(&wrong[..PAYLOAD_LEN - 1]), None);
        let mut too_large = [0; MAX_RELAY_DATA + 1];
        too_large[0] = VERSION;
        too_large[1..3].copy_from_slice(&((MAX_RELAY_DATA - 2) as u16).to_be_bytes());
        assert_eq!(digest_v1(&too_large), None);
    }
}
