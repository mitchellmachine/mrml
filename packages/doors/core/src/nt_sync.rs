//! NT event and semaphore state transitions on exclusively borrowed objects.
//!
//! A native owner must resolve a live, authorized handle before borrowing
//! an object and serialize waits and signals. These values contain no handles,
//! waiter identities, or scheduler state.

use core::num::NonZeroU32;

/// Determines whether a successful acquisition consumes an event's signal.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum EventResetMode {
    Manual,
    Automatic,
}

/// A binary signal with a fixed reset mode.
#[derive(Debug)]
pub struct Event {
    reset_mode: EventResetMode,
    signaled: bool,
}

impl Event {
    pub const fn new(reset_mode: EventResetMode, signaled: bool) -> Self {
        Self {
            reset_mode,
            signaled,
        }
    }

    pub const fn is_signaled(&self) -> bool {
        self.signaled
    }

    /// Sets the signal and returns its previous state. Repeated sets leave
    /// only one signal available to an automatic event.
    pub const fn set(&mut self) -> bool {
        core::mem::replace(&mut self.signaled, true)
    }

    /// Clears the signal and returns its previous state.
    pub const fn reset(&mut self) -> bool {
        core::mem::replace(&mut self.signaled, false)
    }

    /// Tries to satisfy one wait immediately, without blocking or waking tasks.
    pub const fn try_acquire(&mut self) -> bool {
        let acquired = self.signaled;
        if matches!(self.reset_mode, EventResetMode::Automatic) {
            self.signaled = false;
        }
        acquired
    }
}

/// A supplied initial or released count would exceed the maximum.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SemaphoreLimitExceeded;

/// A bounded count with one permit consumed per successful acquisition.
#[derive(Debug)]
pub struct Semaphore {
    count: u32,
    maximum_count: NonZeroU32,
}

impl Semaphore {
    pub const fn new(
        initial_count: u32,
        maximum_count: NonZeroU32,
    ) -> Result<Self, SemaphoreLimitExceeded> {
        if initial_count > maximum_count.get() {
            return Err(SemaphoreLimitExceeded);
        }
        Ok(Self {
            count: initial_count,
            maximum_count,
        })
    }

    pub const fn count(&self) -> u32 {
        self.count
    }

    pub const fn maximum_count(&self) -> NonZeroU32 {
        self.maximum_count
    }

    /// Tries to consume one permit immediately.
    pub const fn try_acquire(&mut self) -> bool {
        if self.count == 0 {
            return false;
        }
        self.count -= 1;
        true
    }

    /// Adds permits and returns the previous count. If the result exceeds
    /// the maximum, the stored count stays unchanged.
    pub const fn release(&mut self, permits: NonZeroU32) -> Result<u32, SemaphoreLimitExceeded> {
        let Some(count) = self.count.checked_add(permits.get()) else {
            return Err(SemaphoreLimitExceeded);
        };
        if count > self.maximum_count.get() {
            return Err(SemaphoreLimitExceeded);
        }
        Ok(core::mem::replace(&mut self.count, count))
    }
}

#[cfg(test)]
mod wait_set {
    use core::num::NonZeroU32;

    use super::{Event, EventResetMode, Semaphore};

    const MAX_WAIT_OBJECTS: usize = 4;

    // The owner must resolve every handle under its wait grant and reject
    // duplicate object identities before lending disjoint references.
    pub(super) enum ResolvedWaitObject<'a> {
        Event(&'a mut Event),
        Semaphore(&'a mut Semaphore),
    }

    impl ResolvedWaitObject<'_> {
        pub(super) fn is_ready(&self) -> bool {
            match self {
                Self::Event(event) => event.is_signaled(),
                Self::Semaphore(semaphore) => semaphore.count() != 0,
            }
        }

        fn acquire_ready(&mut self) {
            let acquired = match self {
                Self::Event(event) => event.try_acquire(),
                Self::Semaphore(semaphore) => semaphore.try_acquire(),
            };
            assert!(acquired, "the exclusive borrows preserve checked readiness");
        }
    }

    enum WaitMode {
        Any,
        All,
    }

    #[derive(Debug, Eq, PartialEq)]
    enum WaitOutcome {
        AcquiredOne(usize),
        AcquiredAll,
        WouldBlock,
    }

    #[derive(Debug, Eq, PartialEq)]
    struct InvalidWaitCount;

    // One exclusive owner scope supplies the borrows for both readiness
    // and commit. The only reported index is a position in request order.
    fn try_wait(
        ordered: &mut [ResolvedWaitObject<'_>],
        mode: WaitMode,
    ) -> Result<WaitOutcome, InvalidWaitCount> {
        if ordered.is_empty() || ordered.len() > MAX_WAIT_OBJECTS {
            return Err(InvalidWaitCount);
        }

        let outcome = match mode {
            WaitMode::Any => {
                let Some(position) = ordered.iter().position(ResolvedWaitObject::is_ready) else {
                    return Ok(WaitOutcome::WouldBlock);
                };
                ordered[position].acquire_ready();
                WaitOutcome::AcquiredOne(position)
            }
            WaitMode::All => {
                if !ordered.iter().all(ResolvedWaitObject::is_ready) {
                    return Ok(WaitOutcome::WouldBlock);
                }
                for object in ordered {
                    object.acquire_ready();
                }
                WaitOutcome::AcquiredAll
            }
        };
        Ok(outcome)
    }

    #[test]
    fn borrowed_wait_any_consumes_only_the_first_ready_request() {
        let mut blocked = Event::new(EventResetMode::Automatic, false);
        let mut semaphore = Semaphore::new(2, NonZeroU32::new(2).unwrap()).unwrap();
        let mut later = Event::new(EventResetMode::Automatic, true);

        assert_eq!(
            try_wait(
                &mut [
                    ResolvedWaitObject::Event(&mut blocked),
                    ResolvedWaitObject::Semaphore(&mut semaphore),
                    ResolvedWaitObject::Event(&mut later),
                ],
                WaitMode::Any,
            ),
            Ok(WaitOutcome::AcquiredOne(1))
        );
        assert!(!blocked.is_signaled());
        assert_eq!(semaphore.count(), 1);
        assert!(later.is_signaled());
    }

    #[test]
    fn borrowed_wait_all_preserves_objects_on_refusal_then_commits_together() {
        let mut automatic = Event::new(EventResetMode::Automatic, true);
        let mut manual = Event::new(EventResetMode::Manual, true);
        let mut semaphore = Semaphore::new(0, NonZeroU32::MIN).unwrap();

        assert_eq!(
            try_wait(
                &mut [
                    ResolvedWaitObject::Event(&mut automatic),
                    ResolvedWaitObject::Event(&mut manual),
                    ResolvedWaitObject::Semaphore(&mut semaphore),
                ],
                WaitMode::All,
            ),
            Ok(WaitOutcome::WouldBlock)
        );
        assert!(automatic.is_signaled());
        assert!(manual.is_signaled());
        assert_eq!(semaphore.count(), 0);

        assert_eq!(semaphore.release(NonZeroU32::MIN), Ok(0));
        assert_eq!(
            try_wait(
                &mut [
                    ResolvedWaitObject::Event(&mut automatic),
                    ResolvedWaitObject::Event(&mut manual),
                    ResolvedWaitObject::Semaphore(&mut semaphore),
                ],
                WaitMode::All,
            ),
            Ok(WaitOutcome::AcquiredAll)
        );
        assert!(!automatic.is_signaled());
        assert!(manual.is_signaled());
        assert_eq!(semaphore.count(), 0);
    }

    #[test]
    fn borrowed_wait_all_rechecks_reset_member_before_consuming_the_set() {
        let limit = NonZeroU32::new(2).unwrap();
        let mut semaphore = Semaphore::new(2, limit).unwrap();
        let mut automatic = Event::new(EventResetMode::Automatic, true);
        let mut manual = Event::new(EventResetMode::Manual, false);
        let wait_all = |semaphore: &mut Semaphore, automatic: &mut Event, manual: &mut Event| {
            try_wait(
                &mut [
                    ResolvedWaitObject::Semaphore(semaphore),
                    ResolvedWaitObject::Event(automatic),
                    ResolvedWaitObject::Event(manual),
                ],
                WaitMode::All,
            )
        };

        assert_eq!(
            wait_all(&mut semaphore, &mut automatic, &mut manual),
            Ok(WaitOutcome::WouldBlock)
        );
        assert_eq!(semaphore.count(), 2);
        assert!(automatic.is_signaled());
        assert!(!manual.is_signaled());

        assert!(automatic.reset());
        assert!(!manual.set());
        assert_eq!(
            wait_all(&mut semaphore, &mut automatic, &mut manual),
            Ok(WaitOutcome::WouldBlock)
        );
        assert_eq!(semaphore.count(), 2);
        assert!(!automatic.is_signaled());
        assert!(manual.is_signaled());

        assert!(!automatic.set());
        assert_eq!(
            wait_all(&mut semaphore, &mut automatic, &mut manual),
            Ok(WaitOutcome::AcquiredAll)
        );
        assert_eq!(semaphore.count(), 1);
        assert!(!automatic.is_signaled());
        assert!(manual.is_signaled());
        assert_eq!(
            wait_all(&mut semaphore, &mut automatic, &mut manual),
            Ok(WaitOutcome::WouldBlock)
        );
        assert_eq!(semaphore.count(), 1);
        assert!(!automatic.is_signaled());
        assert!(manual.is_signaled());
    }

    #[test]
    fn borrowed_wait_any_preserves_automatic_signal_until_manual_reset() {
        let mut manual = Event::new(EventResetMode::Manual, true);
        let mut automatic = Event::new(EventResetMode::Automatic, true);
        let wait_any = |manual: &mut Event, automatic: &mut Event| {
            try_wait(
                &mut [
                    ResolvedWaitObject::Event(manual),
                    ResolvedWaitObject::Event(automatic),
                ],
                WaitMode::Any,
            )
        };

        for _ in 0..2 {
            assert_eq!(
                wait_any(&mut manual, &mut automatic),
                Ok(WaitOutcome::AcquiredOne(0))
            );
            assert!(manual.is_signaled());
            assert!(automatic.is_signaled());
        }

        assert!(manual.reset());
        assert_eq!(
            wait_any(&mut manual, &mut automatic),
            Ok(WaitOutcome::AcquiredOne(1))
        );
        assert!(!manual.is_signaled());
        assert!(!automatic.is_signaled());
        assert_eq!(
            wait_any(&mut manual, &mut automatic),
            Ok(WaitOutcome::WouldBlock)
        );
    }

    #[test]
    fn borrowed_wait_refuses_invalid_count_without_consuming_signals() {
        let [mut first, mut second, mut third, mut fourth, mut fifth] =
            core::array::from_fn(|_| Event::new(EventResetMode::Automatic, true));
        assert_eq!(try_wait(&mut [], WaitMode::Any), Err(InvalidWaitCount));
        assert_eq!(
            try_wait(
                &mut [
                    ResolvedWaitObject::Event(&mut first),
                    ResolvedWaitObject::Event(&mut second),
                    ResolvedWaitObject::Event(&mut third),
                    ResolvedWaitObject::Event(&mut fourth),
                    ResolvedWaitObject::Event(&mut fifth),
                ],
                WaitMode::All,
            ),
            Err(InvalidWaitCount)
        );
        assert!(
            [first, second, third, fourth, fifth]
                .iter()
                .all(Event::is_signaled)
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn manual_event_stays_signaled_until_reset() {
        let mut event = Event::new(EventResetMode::Manual, true);
        let mut peer = Event::new(EventResetMode::Manual, false);
        assert!(event.try_acquire());
        assert!(event.try_acquire());
        assert!(!peer.try_acquire());
        assert!(event.reset());
        assert!(!event.reset());
        assert!(!event.try_acquire());
        assert!(!peer.set());
        assert!(peer.try_acquire());
        assert!(peer.is_signaled());
        assert!(!event.is_signaled());
    }

    #[test]
    fn automatic_event_has_one_signal_even_after_repeated_sets() {
        let mut event = Event::new(EventResetMode::Automatic, false);
        assert!(!event.try_acquire());
        assert!(!event.set());
        assert!(event.set());
        assert!(event.try_acquire());
        assert!(!event.is_signaled());
        assert!(!event.try_acquire());

        let mut initially_signaled = Event::new(EventResetMode::Automatic, true);
        assert!(initially_signaled.try_acquire());
        assert!(!initially_signaled.try_acquire());
        assert!(!event.set());
        assert!(event.reset());
        assert!(!event.try_acquire());
    }

    #[test]
    fn semaphore_releases_to_its_limit_and_drains_one_per_wait() {
        let limit = NonZeroU32::new(3).unwrap();
        assert!(matches!(
            Semaphore::new(4, limit),
            Err(SemaphoreLimitExceeded)
        ));
        let mut semaphore = Semaphore::new(1, limit).unwrap();
        assert_eq!(semaphore.maximum_count(), limit);
        assert_eq!(semaphore.release(NonZeroU32::new(2).unwrap()), Ok(1));
        assert_eq!(
            semaphore.release(NonZeroU32::MIN),
            Err(SemaphoreLimitExceeded)
        );
        assert_eq!(semaphore.count(), 3);
        for remaining in [2, 1, 0] {
            assert!(semaphore.try_acquire());
            assert_eq!(semaphore.count(), remaining);
        }
        assert!(!semaphore.try_acquire());
        assert_eq!(semaphore.release(NonZeroU32::MIN), Ok(0));
        assert!(semaphore.try_acquire());
        assert!(!semaphore.try_acquire());
    }

    #[test]
    fn semaphore_overflow_keeps_maximum_count_intact() {
        let mut semaphore = Semaphore::new(u32::MAX, NonZeroU32::MAX).unwrap();
        assert_eq!(
            semaphore.release(NonZeroU32::MIN),
            Err(SemaphoreLimitExceeded)
        );
        assert_eq!(semaphore.count(), u32::MAX);
        assert!(semaphore.try_acquire());
        assert_eq!(semaphore.release(NonZeroU32::MIN), Ok(u32::MAX - 1));
    }
}

// This fixture models publication with local values. The guest application
// synchronization owner and its capability publication path are still absent.
#[cfg(test)]
mod event_publication {
    use core::num::NonZeroU32;

    use super::wait_set::ResolvedWaitObject;
    use super::{Event, EventResetMode, Semaphore, SemaphoreLimitExceeded};

    struct EventSlot {
        incarnation: u32,
        event: Option<Event>,
    }

    struct Reservation<'a> {
        slot: &'a mut EventSlot,
        event: Event,
    }

    impl EventSlot {
        fn reserve(&mut self, event: Event) -> Option<Reservation<'_>> {
            if self.event.is_some() {
                return None;
            }
            // The exclusive borrow reserves the slot. The provisional event
            // stays in the reservation until publication commits.
            Some(Reservation { slot: self, event })
        }
    }

    #[derive(Clone, Copy, Debug, Eq, PartialEq)]
    struct EventReference {
        handle_generation: u32,
        event_incarnation: u32,
    }

    #[derive(Debug, Eq, PartialEq)]
    enum PublicationSlot {
        Unavailable,
        Available,
        Published(EventReference),
    }

    #[derive(Debug, Eq, PartialEq)]
    struct PublicationCapacity;

    struct InertConsumer {
        generation: u32,
        publication: PublicationSlot,
    }

    impl InertConsumer {
        fn publish(
            &mut self,
            reservation: Reservation<'_>,
        ) -> Result<EventReference, PublicationCapacity> {
            if self.publication != PublicationSlot::Available {
                return Err(PublicationCapacity);
            }
            let reference = EventReference {
                handle_generation: self.generation,
                event_incarnation: reservation.slot.incarnation,
            };
            reservation.slot.event = Some(reservation.event);
            self.publication = PublicationSlot::Published(reference);
            Ok(reference)
        }
    }

    #[test]
    fn rejected_semaphore_release_preserves_readiness_and_held_event_reservation() {
        let mut event_slot = EventSlot {
            incarnation: 2,
            event: None,
        };
        let mut consumer = InertConsumer {
            generation: 7,
            publication: PublicationSlot::Available,
        };
        let reservation = event_slot
            .reserve(Event::new(EventResetMode::Manual, true))
            .unwrap();

        let maximum = NonZeroU32::new(3).unwrap();
        let mut semaphore = Semaphore::new(0, maximum).unwrap();
        assert!(!ResolvedWaitObject::Semaphore(&mut semaphore).is_ready());
        assert_eq!(semaphore.release(maximum), Ok(0));
        assert!(ResolvedWaitObject::Semaphore(&mut semaphore).is_ready());
        assert_eq!(
            semaphore.release(NonZeroU32::MIN),
            Err(SemaphoreLimitExceeded)
        );
        assert_eq!(semaphore.count(), maximum.get());
        assert!(ResolvedWaitObject::Semaphore(&mut semaphore).is_ready());

        assert_eq!(consumer.publication, PublicationSlot::Available);
        assert!(reservation.slot.event.is_none());
        assert!(reservation.event.is_signaled());
        let reference = consumer.publish(reservation).unwrap();
        assert_eq!(
            reference,
            EventReference {
                handle_generation: 7,
                event_incarnation: 2,
            }
        );
        assert_eq!(consumer.publication, PublicationSlot::Published(reference));
        assert!(event_slot.event.as_ref().unwrap().is_signaled());
    }

    #[test]
    fn refused_event_publication_keeps_the_slot_reusable() {
        let mut event_slot = EventSlot {
            incarnation: 2,
            event: None,
        };
        let mut consumer = InertConsumer {
            generation: 7,
            publication: PublicationSlot::Unavailable,
        };

        let reservation = event_slot
            .reserve(Event::new(EventResetMode::Manual, true))
            .unwrap();
        assert_eq!(consumer.publish(reservation), Err(PublicationCapacity));
        assert_eq!(consumer.publication, PublicationSlot::Unavailable);
        assert_eq!(consumer.generation, 7);
        assert_eq!(event_slot.incarnation, 2);
        assert!(event_slot.event.is_none());

        consumer.publication = PublicationSlot::Available;
        let retry = event_slot
            .reserve(Event::new(EventResetMode::Automatic, false))
            .unwrap();
        let reference = consumer.publish(retry).unwrap();
        assert_eq!(
            reference,
            EventReference {
                handle_generation: 7,
                event_incarnation: 2
            }
        );
        assert_eq!(consumer.publication, PublicationSlot::Published(reference));
        assert!(!event_slot.event.as_ref().unwrap().is_signaled());
    }

    #[test]
    fn event_publication_capacity_preserves_the_published_peer() {
        let mut peer_slot = EventSlot {
            incarnation: 3,
            event: None,
        };
        let mut consumer = InertConsumer {
            generation: 7,
            publication: PublicationSlot::Available,
        };
        let peer = consumer
            .publish(
                peer_slot
                    .reserve(Event::new(EventResetMode::Manual, true))
                    .unwrap(),
            )
            .unwrap();

        let mut event_slot = EventSlot {
            incarnation: 4,
            event: None,
        };
        let reservation = event_slot
            .reserve(Event::new(EventResetMode::Automatic, false))
            .unwrap();
        assert_eq!(consumer.publish(reservation), Err(PublicationCapacity));
        assert_eq!(consumer.publication, PublicationSlot::Published(peer));
        assert_eq!(consumer.generation, peer.handle_generation);
        assert_eq!(peer_slot.incarnation, peer.event_incarnation);
        assert!(peer_slot.event.as_ref().unwrap().is_signaled());
        assert_eq!(event_slot.incarnation, 4);
        assert!(event_slot.event.is_none());

        let mut available_consumer = InertConsumer {
            generation: 11,
            publication: PublicationSlot::Available,
        };
        let retry = event_slot
            .reserve(Event::new(EventResetMode::Automatic, false))
            .unwrap();
        let published = available_consumer.publish(retry).unwrap();
        assert_eq!(published.event_incarnation, 4);
        assert_eq!(
            available_consumer.publication,
            PublicationSlot::Published(published)
        );
        assert!(!event_slot.event.as_ref().unwrap().is_signaled());
        assert_eq!(consumer.publication, PublicationSlot::Published(peer));
        assert!(peer_slot.event.as_ref().unwrap().is_signaled());
    }
}

// Win32 LONG inputs for new unnamed semaphores and already borrowed releases.
#[cfg(test)]
mod win32_semaphore {
    use core::num::NonZeroU32;

    use super::Semaphore;

    #[derive(Debug, Eq, PartialEq)]
    enum Refusal {
        NonPositiveMaximum,
        InvalidInitial,
        NonPositiveRelease,
        LimitExceeded,
    }

    fn create(initial: i32, maximum: i32) -> Result<Semaphore, Refusal> {
        if maximum <= 0 {
            return Err(Refusal::NonPositiveMaximum);
        }
        if !(0..=maximum).contains(&initial) {
            return Err(Refusal::InvalidInitial);
        }
        let maximum = NonZeroU32::new(maximum as u32).expect("positive LONG");
        Semaphore::new(initial as u32, maximum).map_err(|_| Refusal::InvalidInitial)
    }

    fn release(semaphore: &mut Semaphore, delta: i32) -> Result<u32, Refusal> {
        if delta <= 0 {
            return Err(Refusal::NonPositiveRelease);
        }
        let permits = NonZeroU32::new(delta as u32).expect("positive LONG");
        semaphore
            .release(permits)
            .map_err(|_| Refusal::LimitExceeded)
    }

    #[test]
    fn signed_long_counts_are_checked_before_semaphore_conversion() {
        for maximum in [i32::MIN, -1, 0] {
            assert!(matches!(
                create(0, maximum),
                Err(Refusal::NonPositiveMaximum)
            ));
        }
        for initial in [i32::MIN, -1, 2] {
            assert!(matches!(create(initial, 1), Err(Refusal::InvalidInitial)));
        }
        let empty = create(0, 1).unwrap();
        assert_eq!(empty.count(), 0);
        assert_eq!(empty.maximum_count(), NonZeroU32::MIN);

        let mut semaphore = create(0, i32::MAX).unwrap();
        assert_eq!(release(&mut semaphore, 1), Ok(0));
        for delta in [i32::MIN, -1, 0] {
            assert_eq!(
                release(&mut semaphore, delta),
                Err(Refusal::NonPositiveRelease)
            );
            assert_eq!(semaphore.count(), 1);
        }
        assert_eq!(release(&mut semaphore, i32::MAX - 1), Ok(1));
        assert_eq!(release(&mut semaphore, 1), Err(Refusal::LimitExceeded));
        assert_eq!(semaphore.count(), i32::MAX as u32);
    }
}
