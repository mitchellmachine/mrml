//! Standalone hosted fixture for a caller that retains one in-memory owner.
//! The owner lends a fresh circuit per authorized request. The test controls
//! acknowledgment separately from allocation, application I/O and fencing.

#![no_std]
#![forbid(unsafe_code)]

use core::{
    cell::Cell,
    num::{NonZeroU16, NonZeroU64},
    task::Poll,
};
use mrml_tor::{
    CircuitTransport, Connect, ConsumerSlot, Destination, Error, ExitAddressFamily, Isolation,
    RetirementStatus,
    wire::{RELAY_BODY_LEN, RelayMessage},
};

const BEGIN: u8 = 1;
const DATA: u8 = 2;
const CONNECTED: u8 = 4;

#[derive(Clone, Copy)]
struct Request {
    connect: Connect<'static, u64>,
    stream: u16,
    data: [u8; 4],
}

struct MemoryOwner {
    requests: [Request; 2],
    now: u64,
    allocated: usize,
    drained: usize,
}

impl MemoryOwner {
    fn allocate<'a>(
        &'a mut self,
        connect: Connect<'_, u64>,
        acknowledgment: &'a Cell<Option<u16>>,
    ) -> Result<Circuit<'a>, Error> {
        if self.allocated != self.drained {
            return Err(Error::Unavailable);
        }
        let request = *self
            .requests
            .get(self.allocated)
            .ok_or(Error::Unavailable)?;
        if request.connect != connect {
            return Err(Error::Unauthorized);
        }
        self.allocated += 1;
        Ok(Circuit {
            owner: self,
            request,
            acknowledgment,
            step: Step::Begin,
        })
    }
}

#[derive(Clone, Copy)]
enum Step {
    Begin,
    Connected,
    Write,
    Reply,
    Complete,
    Fenced,
}

struct Circuit<'a> {
    owner: &'a mut MemoryOwner,
    request: Request,
    acknowledgment: &'a Cell<Option<u16>>,
    step: Step,
}

impl CircuitTransport for Circuit<'_> {
    type Time = u64;

    fn authorizes(&self, request: &Connect<'_, u64>) -> bool {
        self.request.connect == *request
    }

    fn now(&mut self) -> Result<u64, Error> {
        Ok(self.owner.now)
    }

    fn fill_entropy(&mut self, out: &mut [u8]) -> Result<(), Error> {
        let out: &mut [u8; 2] = out.try_into().map_err(|_| Error::Entropy)?;
        *out = self.request.stream.to_be_bytes();
        Ok(())
    }

    fn poll_send(&mut self, deadline: u64, message: RelayMessage<'_>) -> Result<Poll<()>, Error> {
        assert_eq!(deadline, self.request.connect.deadline);
        assert_eq!(message.stream, self.request.stream);
        self.step = match (self.step, message.command) {
            (Step::Begin, BEGIN) => Step::Connected,
            (Step::Write, DATA) if message.data == self.request.data => Step::Reply,
            _ => return Err(Error::Protocol),
        };
        Ok(Poll::Ready(()))
    }

    fn poll_receive(
        &mut self,
        deadline: u64,
        out: &mut [u8; RELAY_BODY_LEN],
    ) -> Result<Poll<()>, Error> {
        assert_eq!(deadline, self.request.connect.deadline);
        let (command, data, next): (u8, &[u8], Step) = match self.step {
            Step::Connected => (CONNECTED, &[], Step::Write),
            Step::Reply => (DATA, &self.request.data, Step::Complete),
            _ => return Err(Error::Protocol),
        };
        RelayMessage {
            command,
            stream: self.request.stream,
            data,
        }
        .encode(out)
        .map_err(|_| Error::Protocol)?;
        self.step = next;
        Ok(Poll::Ready(()))
    }

    fn fence(&mut self) {
        assert!(matches!(self.step, Step::Complete));
        self.step = Step::Fenced;
    }

    fn poll_drain(&mut self) -> Result<Poll<()>, Error> {
        assert!(matches!(self.step, Step::Fenced));
        if self.acknowledgment.get() == Some(self.request.stream) {
            self.owner.drained += 1;
            Ok(Poll::Ready(()))
        } else {
            Ok(Poll::Pending)
        }
    }
}

fn exchange(
    owner: &mut MemoryOwner,
    request: Request,
    acknowledgment: &Cell<Option<u16>>,
) -> [u8; 4] {
    let scope = request.connect;
    let slot = ConsumerSlot::new(scope.destination, scope.isolation);
    let mut stream = slot
        .connect(scope, |connect| owner.allocate(connect, acknowledgment))
        .unwrap();
    assert_eq!(stream.poll_open(), Ok(Poll::Pending));
    assert_eq!(stream.poll_open(), Ok(Poll::Ready(())));
    assert_eq!(stream.poll_write(&request.data), Ok(Poll::Ready(4)));
    let mut response = [0; 4];
    assert_eq!(stream.poll_read(&mut response), Ok(Poll::Ready(4)));

    let mut pending = stream.retire_with(response);
    // The previous acknowledgment still exists when the second request gets
    // here. Only an acknowledgment for this circuit releases this result.
    assert_eq!(pending.poll_complete(), Ok(Poll::Pending));
    assert_eq!(pending.status(), RetirementStatus::Pending);
    acknowledgment.set(Some(request.stream));
    let Poll::Ready(result) = pending.poll_complete().unwrap() else {
        panic!("the current circuit acknowledged drain");
    };
    assert_eq!(pending.status(), RetirementStatus::Delivered);
    assert_eq!(pending.poll_complete(), Err(Error::Cancelled));
    result
}

#[test]
fn one_owner_serves_two_typed_requests_with_independent_drain() {
    let destination = Destination::new("caller.example", NonZeroU16::new(443).unwrap()).unwrap();
    let default = Connect {
        destination,
        isolation: Isolation(NonZeroU64::MIN),
        deadline: 10,
    };
    let ipv6_only = Connect {
        destination: destination
            .with_exit_address_family(ExitAddressFamily::Ipv6Only)
            .unwrap(),
        deadline: 20,
        ..default
    };
    let first = Request {
        connect: default,
        stream: 7,
        data: *b"one!",
    };
    let second = Request {
        connect: ipv6_only,
        stream: 9,
        data: *b"two!",
    };
    let mut owner = MemoryOwner {
        requests: [first, second],
        now: 1,
        allocated: 0,
        drained: 0,
    };
    let acknowledgment = Cell::new(None);

    assert_eq!(exchange(&mut owner, first, &acknowledgment), *b"one!");
    assert_eq!((owner.allocated, owner.drained), (1, 1));
    assert_eq!(acknowledgment.get(), Some(first.stream));

    owner.now = 11;
    assert_eq!(exchange(&mut owner, second, &acknowledgment), *b"two!");
    assert_eq!((owner.allocated, owner.drained), (2, 2));
    assert_eq!(acknowledgment.get(), Some(second.stream));
}
