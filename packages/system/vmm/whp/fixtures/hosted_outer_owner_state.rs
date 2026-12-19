//! Inert hosted model for one supervisor-owned pending task.
//! No WHP handle, native thread, guest, or production authority appears here.
//! The real runner must independently prove that its original owner, worker,
//! and cancellation view entered one reserved run transaction.

#![forbid(unsafe_code)]

use std::cell::Cell;
use std::rc::Rc;

#[derive(Default)]
struct Counters {
    issued: Cell<u32>,
    blocked_shutdowns: Cell<u32>,
    confirmed_returns: Cell<u32>,
    joined_obligations: Cell<u32>,
    join_drops: Cell<u32>,
    teardown_grants: Cell<u32>,
    owner_drops: Cell<u32>,
}

struct Owner {
    marker: Box<u8>,
    counters: Rc<Counters>,
}

impl Owner {
    fn new(marker: u8, counters: Rc<Counters>) -> Self {
        Self {
            marker: Box::new(marker),
            counters,
        }
    }

    fn identity(&self) -> *const u8 {
        self.marker.as_ref()
    }
}

impl Drop for Owner {
    fn drop(&mut self) {
        self.counters
            .owner_drops
            .set(self.counters.owner_drops.get() + 1);
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum ReserveError {
    Occupied,
    GenerationExhausted,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum AcceptError {
    NoSlot,
    WrongRun,
    AlreadyConfirmed,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum ReleaseError {
    NoSlot,
    Pending,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum State {
    Pending,
    Confirmed,
}

struct Slot {
    generation: u64,
    identity: Rc<()>,
    owner: Owner,
    join: Option<JoinObligation>,
    state: State,
}

// This is a move-only inert stand-in for an owner-held pending join, not a
// Runtime or native thread. Refusal and shutdown must keep this exact value.
struct JoinObligation {
    identity: Rc<()>,
    counters: Rc<Counters>,
}

impl JoinObligation {
    fn confirm(self) {
        self.counters
            .joined_obligations
            .set(self.counters.joined_obligations.get() + 1);
    }
}

impl Drop for JoinObligation {
    fn drop(&mut self) {
        self.counters
            .join_drops
            .set(self.counters.join_drops.get() + 1);
    }
}

// These values are move-only. Only reserve issues a Task, and only returning
// that Task issues a Completion. The number alone cannot make a completion.
struct Task {
    generation: u64,
    identity: Rc<()>,
}

impl Task {
    fn complete(self) -> Completion {
        Completion {
            generation: self.generation,
            identity: self.identity,
        }
    }
}

struct Completion {
    generation: u64,
    identity: Rc<()>,
}

#[must_use = "the supervisor retains its original owner while a task is pending"]
struct Supervisor {
    next_generation: u64,
    slot: Option<Slot>,
    counters: Rc<Counters>,
}

impl Supervisor {
    fn new(counters: Rc<Counters>) -> Self {
        Self {
            next_generation: 0,
            slot: None,
            counters,
        }
    }

    fn reserve(&mut self, owner: Owner) -> Result<Task, (ReserveError, Owner)> {
        if self.slot.is_some() {
            return Err((ReserveError::Occupied, owner));
        }
        let Some(generation) = self.next_generation.checked_add(1) else {
            return Err((ReserveError::GenerationExhausted, owner));
        };
        let identity = Rc::new(());
        self.next_generation = generation;
        self.slot = Some(Slot {
            generation,
            identity: identity.clone(),
            owner,
            join: Some(JoinObligation {
                identity: identity.clone(),
                counters: self.counters.clone(),
            }),
            state: State::Pending,
        });
        self.counters.issued.set(self.counters.issued.get() + 1);
        Ok(Task {
            generation,
            identity,
        })
    }

    fn owner_identity(&self) -> Option<*const u8> {
        self.slot.as_ref().map(|slot| slot.owner.identity())
    }

    fn join_identity(&self) -> Option<*const ()> {
        self.slot
            .as_ref()
            .and_then(|slot| slot.join.as_ref())
            .map(|join| Rc::as_ptr(&join.identity))
    }

    fn accept(&mut self, completion: Completion) -> Result<(), (AcceptError, Completion)> {
        let Some(slot) = self.slot.as_mut() else {
            return Err((AcceptError::NoSlot, completion));
        };
        if slot.generation != completion.generation
            || !Rc::ptr_eq(&slot.identity, &completion.identity)
        {
            return Err((AcceptError::WrongRun, completion));
        }
        if slot.state == State::Confirmed {
            return Err((AcceptError::AlreadyConfirmed, completion));
        }
        let join = slot
            .join
            .take()
            .expect("pending slot retains its join owner");
        debug_assert!(Rc::ptr_eq(&join.identity, &slot.identity));
        join.confirm();
        slot.state = State::Confirmed;
        self.counters
            .confirmed_returns
            .set(self.counters.confirmed_returns.get() + 1);
        Ok(())
    }

    fn release(&mut self) -> Result<Owner, ReleaseError> {
        match self.slot.as_ref().map(|slot| slot.state) {
            None => return Err(ReleaseError::NoSlot),
            Some(State::Pending) => return Err(ReleaseError::Pending),
            Some(State::Confirmed) => {}
        }
        let slot = self.slot.take().expect("confirmed slot remains owned");
        self.counters
            .teardown_grants
            .set(self.counters.teardown_grants.get() + 1);
        Ok(slot.owner)
    }

    // A shutdown request consumes the supervisor only after a confirmed
    // return. On pending work it returns the *same* supervisor and owner.
    fn request_shutdown(mut self) -> Result<Owner, Self> {
        if self
            .slot
            .as_ref()
            .is_some_and(|slot| slot.state == State::Pending)
        {
            self.counters
                .blocked_shutdowns
                .set(self.counters.blocked_shutdowns.get() + 1);
            return Err(self);
        }
        match self.release() {
            Ok(owner) => Ok(owner),
            Err(ReleaseError::NoSlot) => Err(self),
            Err(ReleaseError::Pending) => unreachable!("pending was checked before release"),
        }
    }
}

#[test]
fn pending_shutdown_returns_same_supervisor_until_one_task_returns() {
    let counts = Rc::new(Counters::default());
    let owner = Owner::new(7, counts.clone());
    let original = owner.identity();
    let mut supervisor = Supervisor::new(counts.clone());
    let task = match supervisor.reserve(owner) {
        Ok(task) => task,
        Err(_) => panic!("the empty supervisor must reserve one owner"),
    };
    assert_eq!(task.generation, 1);
    assert_eq!(supervisor.owner_identity(), Some(original));
    let original_join = supervisor.join_identity();
    assert!(original_join.is_some());
    assert!(matches!(supervisor.release(), Err(ReleaseError::Pending)));
    let mut supervisor = match supervisor.request_shutdown() {
        Err(supervisor) => supervisor,
        Ok(_) => panic!("pending work cannot grant teardown"),
    };
    assert_eq!(supervisor.owner_identity(), Some(original));
    assert_eq!(supervisor.join_identity(), original_join);
    assert_eq!(counts.blocked_shutdowns.get(), 1);
    assert_eq!(counts.owner_drops.get(), 0);
    assert_eq!(counts.joined_obligations.get(), 0);
    assert_eq!(counts.join_drops.get(), 0);
    assert_eq!(counts.teardown_grants.get(), 0);

    assert!(supervisor.accept(task.complete()).is_ok());
    assert_eq!(counts.confirmed_returns.get(), 1);
    assert_eq!(counts.joined_obligations.get(), 1);
    assert_eq!(counts.join_drops.get(), 1);
    assert_eq!(supervisor.join_identity(), None);
    let returned_owner = match supervisor.request_shutdown() {
        Ok(owner) => owner,
        Err(_) => panic!("confirmed work must return the original owner"),
    };
    assert_eq!(returned_owner.identity(), original);
    assert_eq!(counts.issued.get(), 1);
    assert_eq!(counts.teardown_grants.get(), 1);
    assert_eq!(counts.owner_drops.get(), 0);
    drop(returned_owner);
    assert_eq!(counts.owner_drops.get(), 1);
}

#[test]
fn late_completion_after_shutdown_cannot_release_a_later_generation() {
    let counts = Rc::new(Counters::default());
    let mut supervisor = Supervisor::new(counts.clone());
    let first_owner = Owner::new(1, counts.clone());
    let first_identity = first_owner.identity();
    let first = supervisor
        .reserve(first_owner)
        .ok()
        .unwrap();
    let first_join = supervisor.join_identity();
    let mut supervisor = match supervisor.request_shutdown() {
        Err(supervisor) => supervisor,
        Ok(_) => panic!("shutdown cannot release a pending launch"),
    };
    assert_eq!(supervisor.owner_identity(), Some(first_identity));
    assert_eq!(supervisor.join_identity(), first_join);
    assert_eq!(counts.blocked_shutdowns.get(), 1);
    assert_eq!(counts.confirmed_returns.get(), 0);
    assert_eq!(counts.teardown_grants.get(), 0);

    // The original task returns after cancellation was requested. Only that
    // exact move-only return can complete the first reservation.
    assert!(supervisor.accept(first.complete()).is_ok());
    drop(supervisor.release().ok().unwrap());
    let second_owner = Owner::new(2, counts.clone());
    let second_identity = second_owner.identity();
    let second = supervisor.reserve(second_owner).ok().unwrap();
    assert_eq!(second.generation, 2);
    let second_join = supervisor.join_identity();

    let foreign_counts = Rc::new(Counters::default());
    let mut foreign = Supervisor::new(foreign_counts.clone());
    let old_task = foreign
        .reserve(Owner::new(3, foreign_counts.clone()))
        .ok()
        .unwrap();
    assert_eq!(old_task.generation, 1);
    let (error, old_return) = supervisor.accept(old_task.complete()).err().unwrap();
    assert_eq!(error, AcceptError::WrongRun);
    assert_eq!(supervisor.owner_identity(), Some(second_identity));
    assert_eq!(supervisor.join_identity(), second_join);
    assert!(matches!(supervisor.release(), Err(ReleaseError::Pending)));
    assert_eq!(counts.teardown_grants.get(), 1);
    assert_eq!(counts.confirmed_returns.get(), 1);
    assert_eq!(counts.joined_obligations.get(), 1);
    assert_eq!(counts.join_drops.get(), 1);

    assert!(foreign.accept(old_return).is_ok());
    drop(foreign.release().ok().unwrap());
    assert!(supervisor.accept(second.complete()).is_ok());
    let returned = supervisor.release().ok().unwrap();
    assert_eq!(returned.identity(), second_identity);
    drop(returned);
    assert_eq!(counts.issued.get(), 2);
    assert_eq!(counts.confirmed_returns.get(), 2);
    assert_eq!(counts.joined_obligations.get(), 2);
    assert_eq!(counts.join_drops.get(), 2);
    assert_eq!(counts.teardown_grants.get(), 2);
    assert_eq!(counts.owner_drops.get(), 2);
}

#[test]
fn equal_generation_from_another_supervisor_has_no_owner_binding() {
    let first_counts = Rc::new(Counters::default());
    let mut first = Supervisor::new(first_counts.clone());
    let first_owner = Owner::new(6, first_counts.clone());
    let original = first_owner.identity();
    let first_task = first.reserve(first_owner).ok().unwrap();

    let other_counts = Rc::new(Counters::default());
    let mut other = Supervisor::new(other_counts.clone());
    let other_task = other
        .reserve(Owner::new(8, other_counts.clone()))
        .ok()
        .unwrap();
    assert_eq!(first_task.generation, other_task.generation);
    let original_join = first.join_identity();
    let (error, returned) = first.accept(other_task.complete()).err().unwrap();
    assert_eq!(error, AcceptError::WrongRun);
    assert_eq!(first.owner_identity(), Some(original));
    assert_eq!(first.join_identity(), original_join);
    assert_eq!(first_counts.confirmed_returns.get(), 0);
    assert_eq!(first_counts.joined_obligations.get(), 0);
    assert_eq!(first_counts.teardown_grants.get(), 0);

    assert!(other.accept(returned).is_ok());
    drop(other.release().ok().unwrap());
    assert!(first.accept(first_task.complete()).is_ok());
    drop(first.release().ok().unwrap());
    assert_eq!(first_counts.confirmed_returns.get(), 1);
    assert_eq!(first_counts.teardown_grants.get(), 1);
    assert_eq!(first_counts.owner_drops.get(), 1);
}

#[test]
fn occupied_slot_refuses_a_second_owner_without_consuming_it() {
    let counts = Rc::new(Counters::default());
    let mut supervisor = Supervisor::new(counts.clone());
    let first_owner = Owner::new(4, counts.clone());
    let first_identity = first_owner.identity();
    let task = supervisor.reserve(first_owner).ok().unwrap();
    let second_owner = Owner::new(5, counts.clone());
    let second_identity = second_owner.identity();
    let (error, returned) = supervisor.reserve(second_owner).err().unwrap();
    assert_eq!(error, ReserveError::Occupied);
    assert_eq!(returned.identity(), second_identity);
    assert_eq!(supervisor.owner_identity(), Some(first_identity));
    assert!(supervisor.join_identity().is_some());
    assert_eq!(counts.issued.get(), 1);
    assert_eq!(counts.teardown_grants.get(), 0);
    assert_eq!(counts.join_drops.get(), 0);
    drop(returned);
    assert_eq!(counts.owner_drops.get(), 1);
    assert!(supervisor.accept(task.complete()).is_ok());
    drop(supervisor.release().ok().unwrap());
    assert_eq!(counts.owner_drops.get(), 2);
    assert_eq!(counts.joined_obligations.get(), 1);
    assert_eq!(counts.join_drops.get(), 1);
    assert_eq!(counts.teardown_grants.get(), 1);
}
