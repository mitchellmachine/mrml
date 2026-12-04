#![forbid(unsafe_code)]
//! Hosted private stream custody. Owning an endpoint permits one bounded read
//! at a time from an anonymous pipe. There is no address or native constructor.
//! The peer owns the write end. A fence stops submissions but cannot cancel a
//! pending OS read. EOF or completion and worker exit must precede retirement.

use std::io::{self, PipeReader, PipeWriter, Read};
use std::num::NonZeroU64;
use std::sync::Arc;
use std::thread::{self, JoinHandle};

pub const BUFFER_BYTES: usize = 64;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Binding {
    pub provider_generation: NonZeroU64,
    pub consumer_instance: NonZeroU64,
}

#[derive(Clone, Debug)]
pub struct Operation {
    endpoint: Arc<Binding>,
    pub attempt: NonZeroU64,
    pub stream: NonZeroU64,
    pub buffer: NonZeroU64,
}

impl Operation {
    pub fn binding(&self) -> Binding {
        *self.endpoint
    }

    fn matches(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.endpoint, &other.endpoint)
            && self.attempt == other.attempt
            && self.stream == other.stream
            && self.buffer == other.buffer
    }
}

#[derive(Clone, Debug)]
pub struct Retirement(Operation);

pub struct ReadResult {
    pub bytes: [u8; BUFFER_BYTES],
    pub outcome: io::Result<()>,
}

enum Custody {
    Reading(JoinHandle<ReadResult>),
    Drained(ReadResult),
    Quarantined,
}

struct Pending {
    key: Operation,
    fenced: bool,
    custody: Custody,
}

pub struct HostedEndpoint {
    identity: Arc<Binding>,
    last_attempt: u64,
    pending: Option<Pending>,
}

impl HostedEndpoint {
    /// Only admits private host pipes created here. Binding labels carry no
    /// external authority. Possession of this instance scopes all operations.
    pub fn private(binding: Binding) -> Self {
        Self {
            identity: Arc::new(binding),
            last_attempt: 0,
            pending: None,
        }
    }

    pub fn begin(
        &mut self,
        attempt: NonZeroU64,
        stream: NonZeroU64,
        buffer: NonZeroU64,
    ) -> io::Result<(Operation, PipeWriter)> {
        if self.pending.is_some() || attempt.get() <= self.last_attempt {
            return Err(io::ErrorKind::WouldBlock.into());
        }
        let (reader, writer) = io::pipe()?;
        let worker = thread::Builder::new().spawn(move || read_buffer(reader))?;
        let key = Operation {
            endpoint: self.identity.clone(),
            attempt,
            stream,
            buffer,
        };
        self.last_attempt = attempt.get();
        self.pending = Some(Pending {
            key: key.clone(),
            fenced: false,
            custody: Custody::Reading(worker),
        });
        Ok((key, writer))
    }

    pub fn fence(&mut self, key: &Operation) -> bool {
        let Some(pending) = self.pending.as_mut().filter(|p| p.key.matches(key)) else {
            return false;
        };
        pending.fenced = true;
        true
    }

    pub fn poll_retirement(&mut self, key: &Operation) -> Option<Retirement> {
        let pending = self
            .pending
            .as_mut()
            .filter(|p| p.fenced && p.key.matches(key))?;
        if let Custody::Reading(worker) = &pending.custody {
            if !worker.is_finished() {
                return None;
            }
            let Custody::Reading(worker) =
                std::mem::replace(&mut pending.custody, Custody::Quarantined)
            else {
                unreachable!()
            };
            pending.custody = Custody::Drained(worker.join().ok()?);
        }
        matches!(pending.custody, Custody::Drained(_)).then(|| Retirement(pending.key.clone()))
    }

    pub fn release(&mut self, ack: &Retirement) -> Option<ReadResult> {
        let pending = self.pending.as_ref()?;
        if !pending.key.matches(&ack.0) || !matches!(pending.custody, Custody::Drained(_)) {
            return None;
        }
        let Custody::Drained(result) = self.pending.take()?.custody else {
            unreachable!()
        };
        Some(result)
    }
}

fn read_buffer(mut reader: PipeReader) -> ReadResult {
    let mut bytes = [0; BUFFER_BYTES];
    let outcome = reader.read_exact(&mut bytes);
    ReadResult { bytes, outcome }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    use std::time::{Duration, Instant};

    fn id(n: u64) -> NonZeroU64 {
        NonZeroU64::new(n).unwrap()
    }
    fn drained(endpoint: &mut HostedEndpoint, key: &Operation) -> Retirement {
        let limit = Instant::now() + Duration::from_secs(5);
        loop {
            if let Some(ack) = endpoint.poll_retirement(key) {
                return ack;
            }
            assert!(Instant::now() < limit, "pipe worker did not finish");
            thread::yield_now();
        }
    }

    #[test]
    fn retirement_requires_exact_pipe_drain_and_cannot_release_a_successor() {
        let binding = Binding {
            provider_generation: id(7),
            consumer_instance: id(2),
        };
        let mut endpoint = HostedEndpoint::private(binding);
        let (a, mut writer) = endpoint.begin(id(1), id(3), id(4)).unwrap();
        // Labels alone cannot substitute for possession of the admitted endpoint.
        let mut other = HostedEndpoint::private(binding);
        let (foreign, foreign_writer) = other.begin(id(1), id(3), id(4)).unwrap();
        assert!(!endpoint.fence(&foreign));
        drop(foreign_writer);
        assert!(other.fence(&foreign));
        let foreign_ack = drained(&mut other, &foreign);
        assert!(endpoint.release(&foreign_ack).is_none());
        assert!(other.release(&foreign_ack).is_some());
        let mut wrong = a.clone();
        wrong.stream = id(8);
        assert!(!endpoint.fence(&wrong));
        wrong = a.clone();
        wrong.buffer = id(9);
        assert!(!endpoint.fence(&wrong));
        writer.write_all(&[5]).unwrap();
        assert!(endpoint.fence(&a));
        assert!(endpoint.poll_retirement(&a).is_none());
        assert!(endpoint.begin(id(2), id(3), id(4)).is_err());
        writer.write_all(&[6; BUFFER_BYTES - 1]).unwrap();
        let ack = drained(&mut endpoint, &a);
        let result = endpoint.release(&ack).unwrap();
        result.outcome.unwrap();
        assert_eq!(result.bytes[0], 5);
        assert_eq!(result.bytes[1..], [6; BUFFER_BYTES - 1]);
        assert!(endpoint.begin(id(1), id(3), id(4)).is_err());
        let (b, writer) = endpoint.begin(id(2), id(3), id(4)).unwrap();
        assert!(!endpoint.fence(&a));
        assert!(endpoint.release(&ack).is_none());
        drop(writer);
        assert!(endpoint.poll_retirement(&b).is_none());
        assert!(endpoint.fence(&b));
        let ack_b = drained(&mut endpoint, &b);
        assert!(endpoint.release(&ack).is_none());
        assert_eq!(
            endpoint
                .release(&ack_b)
                .unwrap()
                .outcome
                .unwrap_err()
                .kind(),
            io::ErrorKind::UnexpectedEof
        );
    }
}
