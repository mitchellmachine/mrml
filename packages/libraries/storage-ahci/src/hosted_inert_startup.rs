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
    PriorRetirementPending,
}

struct InertCommandWriter {
    writes: u32,
    medium_byte: u8,
}

struct InertControllerBackend {
    writer: InertCommandWriter,
}

impl InertControllerBackend {
    fn new() -> Self {
        Self::with_medium(0x31)
    }

    fn with_medium(medium_byte: u8) -> Self {
        Self {
            writer: InertCommandWriter {
                writes: 0,
                medium_byte,
            },
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum MediumError {
    WrongOwnerOrGeneration,
    Unavailable,
}

// Private and noncopyable. A generation is only a comparison field inside a
// receipt issued by the owner that physically holds the inert backend.
struct MediumReceipt<'a> {
    owner: &'a HostedStartupOwner,
    generation: u64,
}

struct HostedStartupOwner {
    writer: RefCell<Option<InertCommandWriter>>,
    retained: RefCell<Option<InertCommandWriter>>,
    state: Cell<State>,
    generation: Cell<u64>,
    current_receipt: Cell<bool>,
    retired_receipt: Cell<Option<u64>>,
}

impl HostedStartupOwner {
    // The backend is consumed. No activation field, session number, or media
    // generation can be supplied to create a second writer.
    fn from_backend(backend: InertControllerBackend) -> Self {
        Self {
            writer: RefCell::new(Some(backend.writer)),
            retained: RefCell::new(None),
            state: Cell::new(State::Ready),
            generation: Cell::new(1),
            current_receipt: Cell::new(false),
            retired_receipt: Cell::new(None),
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

    fn withdraw(&self) -> Result<(), StartupError> {
        // This bounded model retains only one retired generation. A second
        // withdrawal must not overwrite the original cleanup obligation.
        if self.retired_receipt.get().is_some() || self.retained.borrow().is_some() {
            return Err(StartupError::PriorRetirementPending);
        }
        match self.state.get() {
            State::Ready => self.state.set(State::Retired),
            State::Issued => self.state.set(State::WithdrawalPending),
            _ => return Err(StartupError::Unavailable),
        }
        if matches!(self.state.get(), State::Retired | State::WithdrawalPending)
            && self.current_receipt.replace(false)
        {
            self.retired_receipt.set(Some(self.generation.get()));
        }
        Ok(())
    }

    fn take_retired(&mut self) -> Option<InertCommandWriter> {
        if self.state.get() != State::Retired || self.retired_receipt.get().is_some() {
            return None;
        }
        let writer = self.writer.get_mut().take()?;
        self.state.set(State::Taken);
        Some(writer)
    }

    fn replace(&self, backend: InertControllerBackend) -> Result<(), InertControllerBackend> {
        let next = match self.generation.get().checked_add(1) {
            Some(next) => next,
            None => return Err(backend),
        };
        match self.state.get() {
            State::Taken => {
                if self.writer.borrow().is_some() || self.retained.borrow().is_some() {
                    return Err(backend);
                }
            }
            State::Retired if self.retired_receipt.get().is_some() => {
                if self.retained.borrow().is_some() {
                    return Err(backend);
                }
                let Some(old) = self.writer.borrow_mut().take() else {
                    return Err(backend);
                };
                *self.retained.borrow_mut() = Some(old);
            }
            _ => return Err(backend),
        }
        *self.writer.borrow_mut() = Some(backend.writer);
        self.generation.set(next);
        self.state.set(State::Ready);
        Ok(())
    }

    fn release_medium<'a>(
        &self,
        receipt: MediumReceipt<'a>,
    ) -> Result<(), (MediumError, MediumReceipt<'a>)> {
        if !core::ptr::eq(receipt.owner, self) {
            return Err((MediumError::WrongOwnerOrGeneration, receipt));
        }
        if self.retired_receipt.get() == Some(receipt.generation) {
            self.retired_receipt.set(None);
            self.retained.borrow_mut().take();
            return Ok(());
        }
        if self.generation.get() == receipt.generation && self.current_receipt.replace(false) {
            return Ok(());
        }
        Err((MediumError::WrongOwnerOrGeneration, receipt))
    }
}

#[must_use = "the original startup owner must receive the writer back"]
struct IssuedWriter<'a> {
    owner: &'a HostedStartupOwner,
    writer: Option<InertCommandWriter>,
}

impl<'a> IssuedWriter<'a> {
    fn issue_medium(&self) -> Result<MediumReceipt<'a>, MediumError> {
        if self.owner.state.get() != State::Issued || self.owner.current_receipt.replace(true) {
            return Err(MediumError::Unavailable);
        }
        Ok(MediumReceipt {
            owner: self.owner,
            generation: self.owner.generation.get(),
        })
    }

    fn read_medium(&self, receipt: &MediumReceipt<'_>) -> Result<u8, MediumError> {
        if !core::ptr::eq(receipt.owner, self.owner)
            || receipt.generation != self.owner.generation.get()
        {
            return Err(MediumError::WrongOwnerOrGeneration);
        }
        if self.owner.state.get() != State::Issued || !self.owner.current_receipt.get() {
            return Err(MediumError::Unavailable);
        }
        self.writer
            .as_ref()
            .map(|writer| writer.medium_byte)
            .ok_or(MediumError::Unavailable)
    }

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
    owner.withdraw().unwrap();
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
    assert_eq!(owner.withdraw(), Err(StartupError::Unavailable));
    assert_eq!(owner.state.get(), State::CleanupPending);
    assert!(matches!(owner.acquire(), Err(StartupError::Unavailable)));
    assert_eq!(owner.writer.get_mut().as_ref().unwrap().writes, 1);
}

#[test]
fn old_medium_receipt_cannot_read_or_release_replacement_or_foreign_owner() {
    let owner = HostedStartupOwner::from_backend(InertControllerBackend::with_medium(0x41));
    let other = HostedStartupOwner::from_backend(InertControllerBackend::with_medium(0x51));
    let issued = owner.acquire().unwrap();
    let old = issued.issue_medium().unwrap();
    assert_eq!(issued.read_medium(&old), Ok(0x41));
    owner.withdraw().unwrap();
    assert_eq!(issued.read_medium(&old), Err(MediumError::Unavailable));
    issued.release();
    assert!(owner
        .replace(InertControllerBackend::with_medium(0x42))
        .is_ok());
    let replacement = owner.acquire().unwrap();
    let current = replacement.issue_medium().unwrap();
    assert_eq!(replacement.read_medium(&current), Ok(0x42));
    assert_eq!(
        replacement.read_medium(&old),
        Err(MediumError::WrongOwnerOrGeneration)
    );
    let other_writer = other.acquire().unwrap();
    let other_receipt = other_writer.issue_medium().unwrap();
    assert_eq!(
        other_writer.read_medium(&old),
        Err(MediumError::WrongOwnerOrGeneration)
    );
    let old = match other.release_medium(old) {
        Err((MediumError::WrongOwnerOrGeneration, old)) => old,
        _ => panic!("foreign cleanup must preserve the original receipt"),
    };
    assert!(owner.retained.borrow().is_some());
    assert_eq!(owner.retired_receipt.get(), Some(1));
    assert!(owner.release_medium(old).is_ok());
    assert!(owner.retained.borrow().is_none());
    assert_eq!(owner.generation.get(), 2);
    assert_eq!(replacement.read_medium(&current), Ok(0x42));
    assert_eq!(other_writer.read_medium(&other_receipt), Ok(0x51));
    assert!(replacement.owner.release_medium(current).is_ok());
    assert!(other.release_medium(other_receipt).is_ok());
    replacement.release();
    other_writer.release();
}

fn sequential_withdrawal_preserves_both_receipts(release_new_first: bool) {
    let mut owner = HostedStartupOwner::from_backend(InertControllerBackend::with_medium(0x41));
    let other = HostedStartupOwner::from_backend(InertControllerBackend::with_medium(0x51));
    let old_writer = owner.acquire().unwrap();
    let old = old_writer.issue_medium().unwrap();
    owner.withdraw().unwrap();
    old_writer.release();
    assert!(owner
        .replace(InertControllerBackend::with_medium(0x42))
        .is_ok());
    let mut new_writer = owner.acquire().unwrap();
    let new = new_writer.issue_medium().unwrap();
    let other_writer = other.acquire().unwrap();
    let other_receipt = other_writer.issue_medium().unwrap();

    assert_eq!(owner.withdraw(), Err(StartupError::PriorRetirementPending));
    assert_eq!(owner.state.get(), State::Issued);
    assert_eq!(owner.retired_receipt.get(), Some(1));
    assert!(owner.retained.borrow().is_some());
    assert_eq!(new_writer.read_medium(&new), Ok(0x42));
    new_writer.write().unwrap();
    assert_eq!(other_writer.read_medium(&other_receipt), Ok(0x51));

    if release_new_first {
        assert!(owner.release_medium(new).is_ok());
        assert_eq!(owner.retired_receipt.get(), Some(1));
        assert!(owner.retained.borrow().is_some());
        assert!(owner.release_medium(old).is_ok());
    } else {
        assert!(owner.release_medium(old).is_ok());
        assert!(owner.current_receipt.get());
        assert_eq!(new_writer.read_medium(&new), Ok(0x42));
        assert!(owner.release_medium(new).is_ok());
    }
    assert!(owner.retained.borrow().is_none());
    assert_eq!(owner.retired_receipt.get(), None);
    owner.withdraw().unwrap();
    assert_eq!(new_writer.write(), Err(StartupError::Withdrawn));
    new_writer.release();
    assert_eq!(owner.take_retired().unwrap().medium_byte, 0x42);
    assert_eq!(owner.generation.get(), 2);
    assert_eq!(other_writer.read_medium(&other_receipt), Ok(0x51));
    assert!(other.release_medium(other_receipt).is_ok());
    other_writer.release();
}

#[test]
fn second_withdrawal_waits_when_original_receipt_releases_first() {
    sequential_withdrawal_preserves_both_receipts(false);
}

#[test]
fn second_withdrawal_waits_when_replacement_receipt_releases_first() {
    sequential_withdrawal_preserves_both_receipts(true);
}
