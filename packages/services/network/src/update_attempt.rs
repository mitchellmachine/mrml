//! Hosted attempt accounting over Network's existing anonymous-pipe owner.
//! A reservation number is local accounting only. No native circuit issuer exists.
use super::{Binding, HostedRequest, Operation, ReadResult};
use std::io::{self, PipeWriter};
use std::num::NonZeroU64;
use std::time::{Duration, Instant};

/// One initial submission and at most two retries per logical request.
pub const MAX_ATTEMPTS: u64 = 3;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Stage { Entry, Middle, Exit, Origin }

impl Stage {
    fn next(self) -> Option<Self> {
        match self {
            Self::Entry => Some(Self::Middle),
            Self::Middle => Some(Self::Exit),
            Self::Exit => Some(Self::Origin),
            Self::Origin => None,
        }
    }
}

pub struct HostedUpdateAttempts {
    request: HostedRequest,
    stage: Option<Stage>,
}

impl HostedUpdateAttempts {
    pub fn private(binding: Binding, deadline: Instant) -> Self {
        Self { request: HostedRequest::private(binding, deadline), stage: None }
    }

    /// A successful submission gets a new underlying pipe, stream number and
    /// attempt-scoped circuit reservation. Nothing here can dial a destination.
    pub fn begin(&mut self, scratch: NonZeroU64) -> io::Result<(Operation, PipeWriter)> {
        if self.request.endpoint.last_attempt >= MAX_ATTEMPTS {
            return Err(io::Error::other("update attempt limit"));
        }
        let submitted = self.request.begin(scratch)?;
        self.stage = Some(Stage::Entry);
        Ok(submitted)
    }

    /// A stage can start once, in order, with the original absolute deadline.
    /// The eventual I/O owner must enforce this deadline on its own operation.
    pub fn enter(&mut self, operation: &Operation, stage: Stage) -> io::Result<Instant> {
        self.enter_at(operation, stage, Instant::now())
    }

    fn enter_at(&mut self, operation: &Operation, stage: Stage, now: Instant) -> io::Result<Instant> {
        self.request.endpoint.pending.as_ref()
            .filter(|p| !p.fenced && p.key.matches(operation))
            .ok_or(io::ErrorKind::PermissionDenied)?;
        if self.stage != Some(stage) {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        if self.request.deadline.saturating_duration_since(now) == Duration::ZERO {
            self.request.cancel(operation);
            return Err(io::ErrorKind::TimedOut.into());
        }
        self.stage = stage.next();
        Ok(self.request.deadline)
    }

    /// Cancel the matching attempt. Scratch remains owned until retirement.
    pub fn cancel(&mut self, operation: &Operation) -> bool {
        self.request.cancel(operation)
    }
    /// Fence first. The underlying owner issues an acknowledgment only after
    /// joining the worker. A missing acknowledgment leaves the slot occupied.
    pub fn retire(&mut self, operation: &Operation) -> Option<ReadResult> {
        if !self.request.fence(operation) { return None; }
        let ack = self.request.poll_retirement(operation)?;
        let mut result = self.request.release(&ack)?;
        if self.stage.is_some() && result.outcome.is_ok() {
            result.outcome = Err(io::ErrorKind::Interrupted.into());
        }
        if result.outcome.is_err() {
            result.bytes.fill(0);
        }
        self.stage = None;
        Some(result)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn full_pipe_bytes_cannot_escape_an_unfinished_or_cancelled_attempt() {
        let id = NonZeroU64::MIN;
        let binding = Binding { provider_generation: id, consumer_instance: id };
        for cancel in [false, true] {
            let limit = Instant::now() + Duration::from_secs(10);
            let mut owner = HostedUpdateAttempts::private(binding, limit);
            let (operation, mut peer) = owner.begin(id).unwrap();
            if cancel {
                for stage in [Stage::Entry, Stage::Middle, Stage::Exit, Stage::Origin] {
                    owner.enter(&operation, stage).unwrap();
                }
                assert!(owner.cancel(&operation));
            }
            std::io::Write::write_all(&mut peer, &[7; super::super::BUFFER_BYTES]).unwrap();
            drop(peer);
            loop {
                if let Some(result) = owner.retire(&operation) {
                    assert_eq!(result.outcome.unwrap_err().kind(), io::ErrorKind::Interrupted);
                    assert_eq!(result.bytes, [0; super::super::BUFFER_BYTES]);
                    break;
                }
                assert!(Instant::now() < limit);
                std::thread::yield_now();
            }
            if cancel {
                assert_eq!(owner.begin(id).err().unwrap().kind(), io::ErrorKind::Interrupted);
            }
        }
    }
    #[test]
    fn observing_a_completed_attempt_does_not_consume_a_successor_generation() {
        use std::io::Write;

        let id = NonZeroU64::MIN;
        let binding = Binding { provider_generation: id, consumer_instance: id };
        let deadline = Instant::now() + Duration::from_secs(10);
        let finish = |owner: &mut HostedUpdateAttempts,
                      operation: &Operation,
                      mut peer: PipeWriter,
                      value| {
            for stage in [Stage::Entry, Stage::Middle, Stage::Exit, Stage::Origin] {
                assert_eq!(owner.enter(operation, stage).unwrap(), deadline);
            }
            peer.write_all(&[value; super::super::BUFFER_BYTES]).unwrap();
            drop(peer);
            loop {
                if let Some(result) = owner.retire(operation) {
                    break result;
                }
                assert!(Instant::now() < deadline);
                std::thread::yield_now();
            }
        };

        let mut original = HostedUpdateAttempts::private(binding, deadline);
        let (old, peer) = original.begin(id).unwrap();
        let historical = finish(&mut original, &old, peer, 7);
        assert!(original.retire(&old).is_none());

        let next_binding = Binding {
            provider_generation: NonZeroU64::new(2).unwrap(),
            ..binding
        };
        let mut successor = HostedUpdateAttempts::private(next_binding, deadline);
        let (current, peer) = successor.begin(id).unwrap();
        assert_eq!(current.binding(), next_binding);
        assert_eq!(
            (old.attempt, old.stream, old.buffer),
            (current.attempt, current.stream, current.buffer)
        );
        for _ in 0..2 {
            assert!(historical.outcome.is_ok());
            assert_eq!(historical.bytes, [7; super::super::BUFFER_BYTES]);
            assert_eq!(
                successor.begin(id).err().unwrap().kind(),
                io::ErrorKind::WouldBlock
            );
        }
        assert_eq!(
            successor.enter(&old, Stage::Entry).unwrap_err().kind(),
            io::ErrorKind::PermissionDenied
        );
        assert!(!successor.cancel(&old));
        assert!(successor.retire(&old).is_none());

        let result = finish(&mut successor, &current, peer, 9);
        assert!(result.outcome.is_ok());
        assert_eq!(result.bytes, [9; super::super::BUFFER_BYTES]);
        assert!(successor.retire(&current).is_none());
        assert_eq!(historical.bytes, [7; super::super::BUFFER_BYTES]);
    }

    #[test]
    fn retry_has_one_budget_and_waits_for_the_exact_previous_worker() {
        let id = NonZeroU64::MIN;
        let binding = Binding { provider_generation: id, consumer_instance: id };
        let deadline = Instant::now() + Duration::from_secs(10);
        let mut owner = HostedUpdateAttempts::private(binding, deadline);
        let mut previous = None;
        for n in 1..=MAX_ATTEMPTS {
            let (op, mut peer) = owner.begin(id).unwrap();
            std::io::Write::write_all(&mut peer, &[23]).unwrap();
            assert_eq!((op.attempt.get(), op.stream.get()), (n,n));
            if let Some(old) = &previous {
                assert!(owner.retire(old).is_none());
                assert!(owner.enter(old, Stage::Entry).is_err());
            }
            for stage in [Stage::Entry, Stage::Middle, Stage::Exit, Stage::Origin] {
                assert_eq!(owner.enter(&op, stage).unwrap(), deadline);
                assert!(owner.enter(&op, stage).is_err());
            }
            assert!(owner.retire(&op).is_none());
            assert!(owner.begin(id).is_err());
            drop(peer);
            loop {
                if let Some(result) = owner.retire(&op) {
                    assert!(result.outcome.is_err());
                    assert_eq!(result.bytes, [0; super::super::BUFFER_BYTES]);
                    break;
                }
                assert!(Instant::now() < deadline);
                std::thread::yield_now();
            }
            previous = Some(op);
        }
        assert!(owner.begin(id).is_err());

        let mut owner = HostedUpdateAttempts::private(binding, deadline);
        let (op, peer) = owner.begin(id).unwrap();
        assert_eq!(owner.enter_at(&op, Stage::Entry, deadline).unwrap_err().kind(), io::ErrorKind::TimedOut);
        assert!(owner.enter(&op, Stage::Entry).is_err());
        assert!(owner.begin(id).is_err());
        drop(peer);
        loop {
            if let Some(result) = owner.retire(&op) {
                assert!(result.outcome.is_err());
                assert_eq!(result.bytes, [0; super::super::BUFFER_BYTES]);
                break;
            }
            assert!(Instant::now() < deadline);
            std::thread::yield_now();
        }
        assert!(owner.begin(id).is_err());
    }
}
