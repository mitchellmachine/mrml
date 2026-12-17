use crate::wire::{MAX_RELAY_DATA, RELAY_BODY_LEN, RELAY_HEADER_LEN, RelayMessage};
use core::{
    fmt::Write,
    net::{Ipv4Addr, Ipv6Addr},
    num::{NonZeroU16, NonZeroU64},
    ops::Range,
    task::Poll,
};

const BEGIN: u8 = 1;
const DATA: u8 = 2;
const END: u8 = 3;
const CONNECTED: u8 = 4;
const END_MISC: u8 = 1;
const END_DONE: u8 = 6;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    Destination,
    Unauthorized,
    Unavailable,
    Deadline,
    Cancelled,
    Clock,
    Entropy,
    Transport,
    Protocol,
    RemoteClosed,
    NotOpen,
    EmptyBuffer,
}

/// Address families the circuit exit may use when resolving a DNS destination.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum ExitAddressFamily {
    /// Use the Tor default, sending no flags.
    #[default]
    Default,
    /// Allow IPv6 and leave IPv4 preferred.
    Ipv6Allowed,
    /// Prefer IPv6 when both families are available.
    Ipv6Preferred,
    /// Allow IPv6 and exclude IPv4.
    Ipv6Only,
}

impl ExitAddressFamily {
    fn begin_flags(self) -> u32 {
        const IPV6_OK: u32 = 1 << 0;
        const IPV4_NOT_OK: u32 = 1 << 1;
        const IPV6_PREFERRED: u32 = 1 << 2;

        match self {
            Self::Default => 0,
            Self::Ipv6Allowed => IPV6_OK,
            Self::Ipv6Preferred => IPV6_OK | IPV6_PREFERRED,
            Self::Ipv6Only => IPV6_OK | IPV4_NOT_OK,
        }
    }
}

/// An exit destination. Hostnames are passed to Tor without local resolution.
/// Onion destinations require a separate rendezvous path.
#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Destination<'a> {
    host: &'a str,
    port: NonZeroU16,
    exit_address_family: ExitAddressFamily,
}

impl<'a> Destination<'a> {
    pub fn new(host: &'a str, port: NonZeroU16) -> Result<Self, Error> {
        if host.len() > 253 {
            return Err(Error::Destination);
        }
        let name = host.strip_suffix('.').unwrap_or(host);
        if host.parse::<Ipv6Addr>().is_err()
            && (name
                .rsplit('.')
                .next()
                .is_some_and(|tld| tld.eq_ignore_ascii_case("onion"))
                || !name.split('.').all(valid_label))
        {
            return Err(Error::Destination);
        }
        Ok(Self {
            host,
            port,
            exit_address_family: ExitAddressFamily::Default,
        })
    }

    pub fn host(self) -> &'a str {
        self.host
    }
    pub fn port(self) -> NonZeroU16 {
        self.port
    }

    /// Select the exit's DNS address-family policy. The selection is part of
    /// the exact destination compared by the consumer slot and circuit owner.
    /// Non-default policies on IP literals return [Error::Destination].
    pub fn with_exit_address_family(mut self, policy: ExitAddressFamily) -> Result<Self, Error> {
        if policy != ExitAddressFamily::Default
            && (self.host.contains(':') || self.host.parse::<Ipv4Addr>().is_ok())
        {
            return Err(Error::Destination);
        }
        self.exit_address_family = policy;
        Ok(self)
    }

    pub fn exit_address_family(self) -> ExitAddressFamily {
        self.exit_address_family
    }

    fn encode(self, buffer: &mut [u8; MAX_RELAY_DATA]) -> Result<usize, Error> {
        let mut start = &mut buffer[..];
        if self.host.contains(':') {
            write!(
                &mut AddressWriter(&mut start),
                "[{}]:{}\0",
                self.host,
                self.port
            )
        } else {
            write!(
                &mut AddressWriter(&mut start),
                "{}:{}\0",
                self.host,
                self.port
            )
        }
        .map_err(|_| Error::Destination)?;
        let len = MAX_RELAY_DATA - start.len();
        buffer[..len].make_ascii_lowercase();
        let flags = self.exit_address_family.begin_flags();
        if flags == 0 {
            return Ok(len);
        }
        let flags = flags.to_be_bytes();
        let end = len + flags.len();
        buffer
            .get_mut(len..end)
            .ok_or(Error::Destination)?
            .copy_from_slice(&flags);
        Ok(end)
    }
}

fn valid_label(label: &str) -> bool {
    !label.is_empty()
        && label.len() <= 63
        && !label.starts_with('-')
        && !label.ends_with('-')
        && label
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-')
}

struct AddressWriter<'a, 'b>(&'a mut &'b mut [u8]);

impl Write for AddressWriter<'_, '_> {
    fn write_str(&mut self, text: &str) -> core::fmt::Result {
        let (head, rest) = core::mem::take(self.0)
            .split_at_mut_checked(text.len())
            .ok_or(core::fmt::Error)?;
        head.copy_from_slice(text.as_bytes());
        *self.0 = rest;
        Ok(())
    }
}

/// Local connection partition selected by the caller. It never enters a cell.
#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Isolation(pub NonZeroU64);

#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Connect<'a, T> {
    pub destination: Destination<'a>,
    pub isolation: Isolation,
    pub deadline: T,
}

/// The adapter owns one fresh circuit, not a socket factory. Admission binds the
/// exact request independently of peer bytes in one monotonic clock epoch.
pub trait CircuitTransport {
    type Time: Copy + Ord;

    fn authorizes(&self, request: &Connect<'_, Self::Time>) -> bool;
    fn now(&mut self) -> Result<Self::Time, Error>;
    fn fill_entropy(&mut self, output: &mut [u8]) -> Result<(), Error>;

    /// Ready transfers one whole message. Pending retains none of this offer.
    /// The owner handles partial ciphertext writes and relay flow control.
    fn poll_send(
        &mut self,
        deadline: Self::Time,
        message: RelayMessage<'_>,
    ) -> Result<Poll<()>, Error>;

    /// Ready supplies one complete, authenticated relay body for this circuit
    /// and exit hop. The owner processes circuit control and flow-control cells.
    /// Pending or an error transfers no body. If the owner stops a receive,
    /// retain this adapter for drain. Keep pending state and buffers on the
    /// owner side, without retaining the caller's scratch borrow across polls.
    fn poll_receive(
        &mut self,
        deadline: Self::Time,
        body: &mut [u8; RELAY_BODY_LEN],
    ) -> Result<Poll<()>, Error>;

    /// Fence this circuit immediately. Stop accepting I/O and prevent pending
    /// I/O from delivering bytes to the consumer. Fencing leaves retirement
    /// pending until the owner confirms drain.
    fn fence(&mut self);

    /// Drive teardown on the same owned circuit. Ready requires authenticated
    /// owner confirmation and drained operations. Dropping the adapter before
    /// Ready must abandon the selection without allowing its reuse.
    fn poll_drain(&mut self) -> Result<Poll<()>, Error>;
}

#[derive(Clone, Copy, Eq, PartialEq)]
enum Phase {
    Fresh,
    SendBegin,
    WaitConnected,
    Open,
    SendEnd,
    Fenced,
    Retired,
    Lost,
}

/// A snapshot of a stream after the caller has obtained a circuit owner.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum StreamStatus {
    /// The caller still has to drive the opening exchange.
    Opening,
    /// The opening exchange succeeded and stream I/O can be polled.
    Open,
    /// Application I/O has stopped and owner drain has yet to be confirmed.
    Draining,
    /// The owner confirmed drain.
    Retired,
    /// The owner failed to confirm drain and its consumer slot cannot be reused.
    DrainFailed,
}

/// Read-only details about an outbound stream's current phase.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct StreamObservation {
    /// The same phase reported by [OutboundStream::status].
    pub status: StreamStatus,
    /// The owner accepted BEGIN and the stream is waiting for matching CONNECTED.
    pub awaiting_connected: bool,
    /// A matching clean peer END ended reads on this stream.
    pub peer_eof: bool,
}

/// One outbound stream consumes one admitted circuit. The application owns
/// TLS, HTTP and retry policy. The core has no dial or fallback path.
pub struct OutboundStream<'a, T: CircuitTransport> {
    owner: T,
    request: Connect<'a, T::Time>,
    last_time: Option<T::Time>,
    phase: Phase,
    stream: u16,
    body: [u8; RELAY_BODY_LEN],
    unread: Range<usize>,
    eof: bool,
    end_accepted: bool,
}

/// Owns an application result and the fenced stream awaiting retirement.
/// Dropping this value discards the result and abandons an undrained stream.
#[must_use = "keep polling retirement to receive the result and release the consumer slot"]
pub struct RetiringStream<'a, T: CircuitTransport, R> {
    state: RetirementState<'a, T, R>,
}

enum RetirementState<'a, T: CircuitTransport, R> {
    Pending(OutboundStream<'a, T>, R),
    Delivered,
    Failed,
}

/// Status of application-result delivery through a [RetiringStream].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RetirementStatus {
    /// The wrapper still holds the result while awaiting owner drain.
    Pending,
    /// [RetiringStream::poll_complete] returned the result after owner drain.
    Delivered,
    /// A drain error ended the operation and discarded the result.
    Failed,
}

impl<'a, T: CircuitTransport, R> RetiringStream<'a, T, R> {
    /// Discard any held application result and keep the same retirement.
    /// The returned handle reports only owner-confirmed drain. A pending
    /// drain still holds the slot, and an already terminal state stays terminal.
    pub fn discard_result(self) -> RetiringStream<'a, T, ()> {
        let state = match self.state {
            RetirementState::Pending(stream, result) => {
                drop(result);
                RetirementState::Pending(stream, ())
            }
            RetirementState::Delivered => RetirementState::Delivered,
            RetirementState::Failed => RetirementState::Failed,
        };
        RetiringStream { state }
    }

    /// Observe result delivery without advancing drain or taking the result.
    pub fn status(&self) -> RetirementStatus {
        match &self.state {
            RetirementState::Pending(..) => RetirementStatus::Pending,
            RetirementState::Delivered => RetirementStatus::Delivered,
            RetirementState::Failed => RetirementStatus::Failed,
        }
    }

    /// Returns the result once, after the owner confirms drain. A drain error
    /// discards the result and ends this operation. Polling after a terminal
    /// result returns [Error::Cancelled] and preserves [Self::status].
    pub fn poll_complete(&mut self) -> Result<Poll<R>, Error> {
        let RetirementState::Pending(stream, _) = &mut self.state else {
            return Err(Error::Cancelled);
        };
        match stream.poll_retire() {
            Ok(Poll::Pending) => Ok(Poll::Pending),
            Ok(Poll::Ready(())) => {
                let state = core::mem::replace(&mut self.state, RetirementState::Delivered);
                match state {
                    RetirementState::Pending(_, result) => Ok(Poll::Ready(result)),
                    _ => Err(Error::Cancelled),
                }
            }
            Err(error) => {
                self.state = RetirementState::Failed;
                Err(error)
            }
        }
    }
}

impl<'a, T: CircuitTransport> OutboundStream<'a, T> {
    pub fn new(owner: T, request: Connect<'a, T::Time>) -> Self {
        Self {
            owner,
            request,
            last_time: None,
            phase: Phase::Fresh,
            stream: 0,
            body: [0; RELAY_BODY_LEN],
            unread: 0..0,
            eof: false,
            end_accepted: false,
        }
    }

    /// Observe the last locally established state without polling the owner,
    /// checking the clock, or consuming an event. The caller handles owner
    /// availability before it has a stream to observe.
    pub fn status(&self) -> StreamStatus {
        match self.phase {
            Phase::Fresh | Phase::SendBegin | Phase::WaitConnected => StreamStatus::Opening,
            Phase::Open => StreamStatus::Open,
            Phase::SendEnd | Phase::Fenced => StreamStatus::Draining,
            Phase::Retired => StreamStatus::Retired,
            Phase::Lost => StreamStatus::DrainFailed,
        }
    }

    /// Observe opening progress and clean peer EOF without polling or
    /// consuming input. Peer EOF remains visible after owner retirement.
    /// A retired stream has released its own reservation when opened via
    /// [crate::ConsumerSlot].
    pub fn observation(&self) -> StreamObservation {
        StreamObservation {
            status: self.status(),
            awaiting_connected: self.phase == Phase::WaitConnected,
            peer_eof: self.eof,
        }
    }

    /// Check the application authority against the exact selected destination.
    pub fn matches_destination(&self, destination: Destination<'_>) -> bool {
        self.request.destination == destination
    }

    pub fn poll_open(&mut self) -> Result<Poll<()>, Error> {
        if self.phase == Phase::Fresh {
            if !self.owner.authorizes(&self.request) {
                return self.fail(Error::Unauthorized);
            }
            self.check_time()?;
            let mut id = [0; 2];
            if self.owner.fill_entropy(&mut id).is_err() {
                return self.fail(Error::Entropy);
            }
            self.stream = u16::from_be_bytes(id);
            if self.stream == 0 {
                return self.fail(Error::Entropy);
            }
            self.phase = Phase::SendBegin;
        }
        match self.phase {
            Phase::SendBegin => {
                let mut body = [0; MAX_RELAY_DATA];
                let count = self.request.destination.encode(&mut body)?;
                if self.send(BEGIN, &body[..count])?.is_ready() {
                    self.phase = Phase::WaitConnected;
                }
                Ok(Poll::Pending)
            }
            Phase::WaitConnected => {
                let Some(message) = self.receive()? else {
                    return Ok(Poll::Pending);
                };
                match message.command {
                    CONNECTED if connected_body(message.data) => {
                        self.phase = Phase::Open;
                        Ok(Poll::Ready(()))
                    }
                    END => self.fail(Error::RemoteClosed),
                    _ => self.fail(Error::Protocol),
                }
            }
            Phase::Open => {
                self.check_time()?;
                Ok(Poll::Ready(()))
            }
            _ => Err(Error::Cancelled),
        }
    }

    pub fn poll_read(&mut self, output: &mut [u8]) -> Result<Poll<usize>, Error> {
        if output.is_empty() {
            return Err(Error::EmptyBuffer);
        }
        if self.eof {
            return Ok(Poll::Ready(0));
        }
        self.require_open()?;
        self.check_time()?;
        if self.unread.is_empty() {
            let Some(message) = self.receive()? else {
                return Ok(Poll::Pending);
            };
            match message.command {
                DATA if !message.data.is_empty() => {
                    self.unread = RELAY_HEADER_LEN..RELAY_HEADER_LEN + message.data.len();
                }
                END if message.data.first() == Some(&END_DONE) => {
                    self.cancel();
                    self.eof = true;
                    return Ok(Poll::Ready(0));
                }
                END => return self.fail(Error::RemoteClosed),
                _ => return self.fail(Error::Protocol),
            }
        }
        let end = self.unread.start + self.unread.len().min(output.len());
        let bytes = &self.body[self.unread.start..end];
        output[..bytes.len()].copy_from_slice(bytes);
        self.unread.start = end;
        Ok(Poll::Ready(bytes.len()))
    }

    pub fn poll_write(&mut self, input: &[u8]) -> Result<Poll<usize>, Error> {
        self.require_open()?;
        self.check_time()?;
        let count = input.len().min(MAX_RELAY_DATA);
        if count == 0 {
            return Err(Error::EmptyBuffer);
        }
        Ok(self.send(DATA, &input[..count])?.map(|()| count))
    }

    /// Stop application I/O and offer a client RELAY_END on the original stream.
    ///
    /// An open stream may offer one END per poll. Pending transfers nothing.
    /// The caller may poll again on owner progress or abandon the offer with
    /// [Self::cancel]. A transport or clock error fences the stream and ends
    /// the offer. Polling retirement before acceptance also abandons it.
    ///
    /// Ready means the owner accepted END and the stream is fenced.
    /// Later polls return that same acceptance without consulting the owner.
    /// Keep the stream for [Self::poll_retire] to confirm owner drain.
    pub fn poll_send_end(&mut self) -> Result<Poll<()>, Error> {
        if self.end_accepted {
            return Ok(Poll::Ready(()));
        }
        if self.phase != Phase::SendEnd {
            self.require_open()?;
            self.phase = Phase::SendEnd;
        }
        let result = self.send(END, &[END_MISC])?;
        if result.is_ready() {
            self.end_accepted = true;
            self.cancel();
        }
        Ok(result)
    }

    /// Immediately fence consumer I/O. Poll retirement even after cancellation
    /// or deadline expiry. This operation never reports a drain by itself.
    pub fn cancel(&mut self) {
        if !matches!(self.phase, Phase::Fenced | Phase::Retired | Phase::Lost) {
            self.phase = Phase::Fenced;
            self.unread = 0..0;
            self.owner.fence();
        }
    }

    /// Fence this stream and poll for the exact circuit's authenticated drain.
    /// Keep the stream while pending, including after the request deadline.
    /// Peer EOF and completed application I/O leave retirement separate.
    /// An undrained stream quarantines its consumer slot when dropped.
    pub fn poll_retire(&mut self) -> Result<Poll<()>, Error> {
        self.cancel();
        match self.phase {
            Phase::Retired => Ok(Poll::Ready(())),
            Phase::Lost => Err(Error::Transport),
            _ => match self.owner.poll_drain() {
                Ok(Poll::Pending) => Ok(Poll::Pending),
                Ok(Poll::Ready(())) => {
                    self.phase = Phase::Retired;
                    Ok(Poll::Ready(()))
                }
                Err(_) => {
                    self.phase = Phase::Lost;
                    Err(Error::Transport)
                }
            },
        }
    }

    /// Fence the stream and retain a completed application result until
    /// authenticated drain. This does not validate the application result.
    pub fn retire_with<R>(mut self, result: R) -> RetiringStream<'a, T, R> {
        self.cancel();
        RetiringStream {
            state: RetirementState::Pending(self, result),
        }
    }

    fn require_open(&self) -> Result<(), Error> {
        match self.phase {
            Phase::Open => Ok(()),
            Phase::SendEnd | Phase::Fenced | Phase::Retired | Phase::Lost => Err(Error::Cancelled),
            _ => Err(Error::NotOpen),
        }
    }

    fn check_time(&mut self) -> Result<(), Error> {
        let Ok(now) = self.owner.now() else {
            return self.fail(Error::Clock);
        };
        if self.last_time.is_some_and(|last| now < last) {
            return self.fail(Error::Clock);
        }
        self.last_time = Some(now);
        if now >= self.request.deadline {
            return self.fail(Error::Deadline);
        }
        Ok(())
    }

    fn send(&mut self, command: u8, data: &[u8]) -> Result<Poll<()>, Error> {
        self.check_time()?;
        let result = self.owner.poll_send(
            self.request.deadline,
            RelayMessage {
                command,
                stream: self.stream,
                data,
            },
        );
        self.check_time()?;
        result.or_else(|error| self.fail(error))
    }

    fn receive(&mut self) -> Result<Option<RelayMessage<'_>>, Error> {
        self.check_time()?;
        let result = self
            .owner
            .poll_receive(self.request.deadline, &mut self.body);
        self.check_time()?;
        match result {
            Ok(Poll::Pending) => Ok(None),
            Ok(Poll::Ready(())) => {
                if RelayMessage::decode(&self.body)
                    .is_ok_and(|message| message.stream == self.stream)
                {
                    Ok(RelayMessage::decode(&self.body).ok())
                } else {
                    self.fail(Error::Protocol)
                }
            }
            Err(error) => self.fail(error),
        }
    }

    fn fail<R>(&mut self, error: Error) -> Result<R, Error> {
        self.cancel();
        Err(error)
    }
}

impl<T: CircuitTransport> Drop for OutboundStream<'_, T> {
    fn drop(&mut self) {
        self.cancel();
    }
}

pub(crate) fn connected_body(body: &[u8]) -> bool {
    // Do not retain or use an exit's returned address or TTL.
    body.is_empty() || body.len() == 8 || (body.len() == 25 && body[..5] == [0, 0, 0, 0, 6])
}

#[cfg(test)]
#[path = "stream_lifecycle.rs"]
mod lifecycle;

#[cfg(test)]
mod opening_tests {
    use super::*;
    use crate::ConsumerSlot;

    const DEADLINE: u64 = 11;
    const EMPTY_CONNECTED: &[u8] = &[4, 0, 0, 0, 7, 0, 0, 0, 0, 0, 0];
    const CONNECTED_IPV4: &[u8] = &[
        4, 0, 0, 0, 7, 0, 0, 0, 0, 0, 8, // Relay header
        192, 0, 2, 27, 0, 0, 1, 44, // IPv4 address and 300-second TTL
    ];
    const CONNECTED_IPV6: &[u8] = &[
        4, 0, 0, 0, 7, 0, 0, 0, 0, 0, 25, // Relay header
        0, 0, 0, 0, 6, // IPv6 marker and address type
        0x20, 0x01, 0x0d, 0xb8, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 7, // 2001:db8:1::7
        0, 0, 14, 16, // 3600-second TTL
    ];

    struct OpeningOwner<'a> {
        admitted: Connect<'a, u64>,
        begin: &'a [u8],
        reply: &'a [u8],
        sent: bool,
    }

    impl CircuitTransport for OpeningOwner<'_> {
        type Time = u64;

        fn authorizes(&self, request: &Connect<'_, Self::Time>) -> bool {
            self.admitted == *request
        }

        fn now(&mut self) -> Result<Self::Time, Error> {
            Ok(1)
        }

        fn fill_entropy(&mut self, output: &mut [u8]) -> Result<(), Error> {
            output.copy_from_slice(&[0, 7]);
            Ok(())
        }

        fn poll_send(
            &mut self,
            deadline: Self::Time,
            message: RelayMessage<'_>,
        ) -> Result<Poll<()>, Error> {
            assert!(!self.sent);
            assert_eq!(deadline, DEADLINE);
            let mut encoded = [0xa5; RELAY_BODY_LEN];
            message.encode(&mut encoded).unwrap();

            let [hi, lo] = u16::try_from(self.begin.len()).unwrap().to_be_bytes();
            let mut expected = [0xa5; RELAY_BODY_LEN];
            expected[..RELAY_HEADER_LEN].copy_from_slice(&[1, 0, 0, 0, 7, 0, 0, 0, 0, hi, lo]);
            expected[RELAY_HEADER_LEN..RELAY_HEADER_LEN + self.begin.len()]
                .copy_from_slice(self.begin);
            assert_eq!(encoded, expected);

            let decoded = RelayMessage::decode(&encoded).unwrap();
            assert_eq!(
                (decoded.command, decoded.stream, decoded.data),
                (1, 7, self.begin)
            );
            self.sent = true;
            Ok(Poll::Ready(()))
        }

        fn poll_receive(
            &mut self,
            deadline: Self::Time,
            body: &mut [u8; RELAY_BODY_LEN],
        ) -> Result<Poll<()>, Error> {
            assert!(self.sent);
            assert_eq!(deadline, DEADLINE);
            body.fill(0);
            body[..self.reply.len()].copy_from_slice(self.reply);
            Ok(Poll::Ready(()))
        }

        fn fence(&mut self) {}

        fn poll_drain(&mut self) -> Result<Poll<()>, Error> {
            unreachable!("opening fixture does not poll retirement")
        }
    }

    fn check_open(destination: Destination<'_>, begin: &[u8], reply: &[u8]) {
        let isolation = Isolation(NonZeroU64::MIN);
        let request = Connect {
            destination,
            isolation,
            deadline: DEADLINE,
        };
        let slot = ConsumerSlot::new(destination, isolation);
        let mut stream = slot
            .connect(request, |selected| {
                assert!(selected == request);
                Ok(OpeningOwner {
                    admitted: selected,
                    begin,
                    reply,
                    sent: false,
                })
            })
            .unwrap();

        assert_eq!(stream.poll_open(), Ok(Poll::Pending));
        assert_eq!(stream.poll_open(), Ok(Poll::Ready(())));
        assert!(stream.matches_destination(destination));
        for alternative in ["192.0.2.27", "2001:db8:1::7"] {
            assert!(
                !stream.matches_destination(
                    Destination::new(alternative, destination.port()).unwrap()
                )
            );
        }
    }

    #[test]
    fn relay_begin_serializes_dns_ipv4_and_bracketed_ipv6() {
        for (host, port, wire) in [
            ("Mixed.Example", 443, &b"mixed.example:443\0"[..]),
            ("192.0.2.19", 65_535, &b"192.0.2.19:65535\0"[..]),
            ("2001:DB8::42", 8443, &b"[2001:db8::42]:8443\0"[..]),
        ] {
            let destination = Destination::new(host, NonZeroU16::new(port).unwrap()).unwrap();
            check_open(destination, wire, EMPTY_CONNECTED);
        }
    }

    #[test]
    fn relay_connected_accepts_empty_ipv4_and_ipv6_without_rebinding() {
        let destination =
            Destination::new("selected.example", NonZeroU16::new(443).unwrap()).unwrap();
        for reply in [EMPTY_CONNECTED, CONNECTED_IPV4, CONNECTED_IPV6] {
            check_open(destination, b"selected.example:443\0", reply);
        }
    }

    #[test]
    fn relay_dns_failure_preserves_the_selected_family_policy() {
        let host = "unavailable.example";
        let port = NonZeroU16::new(443).unwrap();
        let default = Destination::new(host, port).unwrap();
        let destination = default
            .with_exit_address_family(ExitAddressFamily::Ipv6Only)
            .unwrap();
        let isolation = Isolation(NonZeroU64::MIN);
        let request = Connect {
            destination,
            isolation,
            deadline: DEADLINE,
        };
        let slot = ConsumerSlot::new(destination, isolation);
        // RELAY_END with one reason byte, REASON_RESOLVEFAILED (2).
        let resolve_failed = [END, 0, 0, 0, 7, 0, 0, 0, 0, 0, 1, 2];
        let mut stream = slot
            .connect(request, |selected| {
                assert!(selected == request);
                Ok(OpeningOwner {
                    admitted: selected,
                    begin: b"unavailable.example:443\0\x00\x00\x00\x03",
                    reply: &resolve_failed,
                    sent: false,
                })
            })
            .unwrap();

        assert_eq!(stream.poll_open(), Ok(Poll::Pending));
        assert!(stream.observation().awaiting_connected);
        assert_eq!(stream.poll_open(), Err(Error::RemoteClosed));
        assert_eq!(stream.status(), StreamStatus::Draining);
        assert!(!stream.observation().awaiting_connected);
        assert!(!stream.observation().peer_eof);
        assert!(stream.matches_destination(destination));
        assert!(!stream.matches_destination(default));
        for host in ["192.0.2.27", "2001:db8:1::7"] {
            assert!(!stream.matches_destination(Destination::new(host, port).unwrap()));
        }
        assert_eq!(stream.poll_open(), Err(Error::Cancelled));
        let mut output = [0xa5; 4];
        assert_eq!(stream.poll_read(&mut output), Err(Error::Cancelled));
        assert_eq!(output, [0xa5; 4]);
    }

    #[test]
    fn relay_begin_encodes_opt_in_dns_flags_after_the_terminator() {
        let destination = Destination::new("Mixed.Example", NonZeroU16::new(443).unwrap()).unwrap();
        for (policy, wire) in [
            (
                ExitAddressFamily::Ipv6Allowed,
                b"mixed.example:443\0\x00\x00\x00\x01",
            ),
            (
                ExitAddressFamily::Ipv6Preferred,
                b"mixed.example:443\0\x00\x00\x00\x05",
            ),
            (
                ExitAddressFamily::Ipv6Only,
                b"mixed.example:443\0\x00\x00\x00\x03",
            ),
        ] {
            check_open(
                destination.with_exit_address_family(policy).unwrap(),
                wire,
                EMPTY_CONNECTED,
            );
        }
    }

    #[test]
    fn ip_literals_refuse_non_default_dns_policy_and_omit_default_flags() {
        for (host, port, wire) in [
            ("192.0.2.19", 443, &b"192.0.2.19:443\0"[..]),
            ("2001:DB8::42", 8443, &b"[2001:db8::42]:8443\0"[..]),
        ] {
            let literal = Destination::new(host, NonZeroU16::new(port).unwrap()).unwrap();
            for policy in [
                ExitAddressFamily::Ipv6Allowed,
                ExitAddressFamily::Ipv6Preferred,
                ExitAddressFamily::Ipv6Only,
            ] {
                assert!(matches!(
                    literal.with_exit_address_family(policy),
                    Err(Error::Destination)
                ));
            }
            let selected = literal
                .with_exit_address_family(ExitAddressFamily::Default)
                .unwrap();
            assert_eq!(selected.exit_address_family(), ExitAddressFamily::Default);
            check_open(selected, wire, EMPTY_CONNECTED);
        }
    }

    #[test]
    fn a_different_dns_policy_requires_both_slot_and_owner_authorization() {
        let destination =
            Destination::new("selected.example", NonZeroU16::new(443).unwrap()).unwrap();
        let isolation = Isolation(NonZeroU64::MIN);
        let request = Connect {
            destination: destination
                .with_exit_address_family(ExitAddressFamily::Ipv6Only)
                .unwrap(),
            isolation,
            deadline: DEADLINE,
        };
        let slot = ConsumerSlot::new(destination, isolation);
        assert!(matches!(
            slot.connect::<OpeningOwner<'_>>(request, |_| panic!(
                "different policy allocated a circuit"
            )),
            Err(Error::Unauthorized)
        ));

        let slot = ConsumerSlot::new(request.destination, isolation);
        let mut stream = slot
            .connect(request, |selected| {
                Ok(OpeningOwner {
                    admitted: Connect {
                        destination,
                        ..selected
                    },
                    begin: &[],
                    reply: EMPTY_CONNECTED,
                    sent: false,
                })
            })
            .unwrap();
        assert_eq!(stream.poll_open(), Err(Error::Unauthorized));
    }
}
