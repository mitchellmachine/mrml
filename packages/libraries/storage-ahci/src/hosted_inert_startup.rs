//! Inert hosted model of startup writer custody. This module is never compiled
//! into the device provider and cannot issue an AHCI port or mounted lease.

use core::cell::{Cell, RefCell};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum State {
    Ready,
    Issued,
    WithdrawalPending,
    Retired,
    CleanupPending,
    Taken,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum StartupError {
    Unavailable,
    Withdrawn,
}

struct InertCommandWriter {
    writes: u32,
}

struct InertControllerBackend {
    writer: InertCommandWriter,
}

impl InertControllerBackend {
    fn new() -> Self {
        Self {
            writer: InertCommandWriter { writes: 0 },
        }
    }
}

struct HostedStartupOwner {
    writer: RefCell<Option<InertCommandWriter>>,
    state: Cell<State>,
}

impl HostedStartupOwner {
    // The backend is consumed. No activation field, session number, or media
    // generation can be supplied to create a second writer.
    fn from_backend(backend: InertControllerBackend) -> Self {
        Self {
            writer: RefCell::new(Some(backend.writer)),
            state: Cell::new(State::Ready),
        }
    }

    fn acquire(&self) -> Result<IssuedWriter<'_>, StartupError> {
        if self.state.get() != State::Ready {
            return Err(StartupError::Unavailable);
        }
        let writer = self
            .writer
            .borrow_mut()
            .take()
            .ok_or(StartupError::Unavailable)?;
        self.state.set(State::Issued);
        Ok(IssuedWriter {
            owner: self,
            writer: Some(writer),
        })
    }

    fn withdraw(&self) {
        match self.state.get() {
            State::Ready => self.state.set(State::Retired),
            State::Issued => self.state.set(State::WithdrawalPending),
            _ => {}
        }
    }

    fn take_retired(&mut self) -> Option<InertCommandWriter> {
        if self.state.get() != State::Retired {
            return None;
        }
        let writer = self.writer.get_mut().take()?;
        self.state.set(State::Taken);
        Some(writer)
    }
}

#[must_use = "the original startup owner must receive the writer back"]
struct IssuedWriter<'a> {
    owner: &'a HostedStartupOwner,
    writer: Option<InertCommandWriter>,
}

impl IssuedWriter<'_> {
    fn write(&mut self) -> Result<(), StartupError> {
        if self.owner.state.get() != State::Issued {
            return Err(StartupError::Withdrawn);
        }
        let writer = self.writer.as_mut().ok_or(StartupError::Unavailable)?;
        writer.writes += 1;
        Ok(())
    }

    fn release(mut self) {
        let writer = self
            .writer
            .take()
            .expect("issued writer is owned until release");
        *self.owner.writer.borrow_mut() = Some(writer);
        self.owner.state.set(match self.owner.state.get() {
            State::Issued => State::Ready,
            State::WithdrawalPending => State::Retired,
            _ => State::CleanupPending,
        });
    }
}

impl Drop for IssuedWriter<'_> {
    fn drop(&mut self) {
        if let Some(writer) = self.writer.take() {
            *self.owner.writer.borrow_mut() = Some(writer);
            self.owner.state.set(State::CleanupPending);
        }
    }
}

#[test]
fn inert_startup_moves_one_writer_then_withdraws_and_releases_exactly_once() {
    let mut owner = HostedStartupOwner::from_backend(InertControllerBackend::new());
    let other = HostedStartupOwner::from_backend(InertControllerBackend::new());
    let mut issued = owner.acquire().unwrap();
    issued.write().unwrap();
    assert!(matches!(owner.acquire(), Err(StartupError::Unavailable)));
    let mut independent = other.acquire().unwrap();
    independent.write().unwrap();
    owner.withdraw();
    assert_eq!(issued.write(), Err(StartupError::Withdrawn));
    assert!(matches!(owner.acquire(), Err(StartupError::Unavailable)));
    issued.release();
    assert!(matches!(owner.acquire(), Err(StartupError::Unavailable)));
    assert_eq!(owner.take_retired().unwrap().writes, 1);
    assert!(owner.take_retired().is_none());
    independent.release();
    let mut again = other.acquire().unwrap();
    again.write().unwrap();
    again.release();
}

#[test]
fn abandoned_writer_remains_with_original_owner_for_cleanup() {
    let mut owner = HostedStartupOwner::from_backend(InertControllerBackend::new());
    {
        let mut issued = owner.acquire().unwrap();
        issued.write().unwrap();
    }
    owner.withdraw();
    assert_eq!(owner.state.get(), State::CleanupPending);
    assert!(matches!(owner.acquire(), Err(StartupError::Unavailable)));
    assert_eq!(owner.writer.get_mut().as_ref().unwrap().writes, 1);
}
