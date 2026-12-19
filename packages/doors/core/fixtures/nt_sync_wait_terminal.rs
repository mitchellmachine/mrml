//! Inert finite-wait ordering checks for the Doors NT queue design.
#![forbid(unsafe_code)]

#[cfg(test)]
mod tests {
    use core::num::NonZeroU32;

    use mrml_windows_compat::nt_sync::{Event, EventResetMode, Semaphore};

    #[derive(Clone, Copy, Debug, Eq, PartialEq)]
    struct WaitId {
        slot: u8,
        generation: u8,
    }

    #[derive(Clone, Copy, Eq, Ord, PartialEq, PartialOrd)]
    struct Tick(u64);

    const WAIT: WaitId = WaitId {
        slot: 0,
        generation: 1,
    };
    const DEADLINE: Tick = Tick(10);

    #[derive(Clone, Copy)]
    enum Action {
        Ready,
        Cancel,
        Expire,
    }

    #[derive(Clone, Copy, Debug, Eq, PartialEq)]
    enum Outcome {
        Acquired,
        Cancelled,
        TimedOut,
    }

    #[derive(Debug, Eq, PartialEq)]
    enum Progress {
        Pending,
        Committed(Outcome),
    }

    #[derive(Debug, Eq, PartialEq)]
    enum Refusal {
        StaleWait,
        AlreadyTerminal(Outcome),
    }

    struct Registration {
        id: WaitId,
        deadline: Tick,
        terminal: Option<Outcome>,
    }

    impl Registration {
        fn pending(id: WaitId, deadline: Tick) -> Self {
            Self {
                id,
                deadline,
                terminal: None,
            }
        }

        fn advance(
            &mut self,
            id: WaitId,
            action: Action,
            observed_at: Tick,
            ready: &mut bool,
        ) -> Result<Progress, Refusal> {
            self.advance_with_acquire(id, action, observed_at, || core::mem::take(ready))
        }

        // The fixture owner supplies its current observation tick. Object
        // acquisition runs only for the current pending wait before expiry.
        fn advance_with_acquire(
            &mut self,
            id: WaitId,
            action: Action,
            observed_at: Tick,
            try_acquire: impl FnOnce() -> bool,
        ) -> Result<Progress, Refusal> {
            if id != self.id {
                return Err(Refusal::StaleWait);
            }
            if let Some(terminal) = self.terminal {
                return Err(Refusal::AlreadyTerminal(terminal));
            }

            let outcome = if observed_at >= self.deadline {
                Outcome::TimedOut
            } else {
                match action {
                    Action::Ready if try_acquire() => Outcome::Acquired,
                    Action::Cancel => Outcome::Cancelled,
                    Action::Ready | Action::Expire => return Ok(Progress::Pending),
                }
            };
            self.terminal = Some(outcome);
            Ok(Progress::Committed(outcome))
        }
    }

    #[test]
    fn acquisition_before_deadline_survives_later_cancellation_and_expiry() {
        let mut wait = Registration::pending(WAIT, DEADLINE);
        let mut ready = true;
        assert_eq!(
            wait.advance(WAIT, Action::Ready, Tick(9), &mut ready),
            Ok(Progress::Committed(Outcome::Acquired))
        );
        assert!(!ready);

        // A subsequent independent signal is still available for another wait.
        ready = true;
        for (action, now) in [
            (Action::Cancel, Tick(9)),
            (Action::Expire, DEADLINE),
            (Action::Ready, Tick(11)),
        ] {
            assert_eq!(
                wait.advance(WAIT, action, now, &mut ready),
                Err(Refusal::AlreadyTerminal(Outcome::Acquired))
            );
            assert!(ready);
        }
        assert_eq!(wait.terminal, Some(Outcome::Acquired));
    }

    #[test]
    fn cancellation_before_readiness_preserves_the_later_signal() {
        let mut wait = Registration::pending(WAIT, DEADLINE);
        let mut ready = false;
        assert_eq!(
            wait.advance(WAIT, Action::Cancel, Tick(9), &mut ready),
            Ok(Progress::Committed(Outcome::Cancelled))
        );
        assert!(!ready);

        ready = true;
        for (action, now) in [(Action::Ready, Tick(9)), (Action::Expire, DEADLINE)] {
            assert_eq!(
                wait.advance(WAIT, action, now, &mut ready),
                Err(Refusal::AlreadyTerminal(Outcome::Cancelled))
            );
            assert!(ready);
        }
        assert_eq!(wait.terminal, Some(Outcome::Cancelled));
    }

    #[test]
    fn deadline_commits_timeout_regardless_of_which_notification_arrives_first() {
        for (first, second, third) in [
            (Action::Ready, Action::Cancel, Action::Expire),
            (Action::Cancel, Action::Expire, Action::Ready),
            (Action::Expire, Action::Ready, Action::Cancel),
        ] {
            let mut wait = Registration::pending(WAIT, DEADLINE);
            let mut ready = true;
            assert_eq!(
                wait.advance(WAIT, first, DEADLINE, &mut ready),
                Ok(Progress::Committed(Outcome::TimedOut))
            );
            for action in [second, third] {
                assert_eq!(
                    wait.advance(WAIT, action, Tick(11), &mut ready),
                    Err(Refusal::AlreadyTerminal(Outcome::TimedOut))
                );
                assert!(ready);
            }
            assert_eq!(wait.terminal, Some(Outcome::TimedOut));
        }
    }

    #[test]
    fn early_expiry_and_notification_without_readiness_leave_the_wait_pending() {
        let mut wait = Registration::pending(WAIT, DEADLINE);
        let mut ready = false;
        assert_eq!(
            wait.advance(WAIT, Action::Expire, Tick(8), &mut ready),
            Ok(Progress::Pending)
        );
        assert_eq!(
            wait.advance(WAIT, Action::Ready, Tick(9), &mut ready),
            Ok(Progress::Pending)
        );
        assert_eq!(wait.terminal, None);
        ready = true;
        assert_eq!(
            wait.advance(WAIT, Action::Ready, Tick(9), &mut ready),
            Ok(Progress::Committed(Outcome::Acquired))
        );
        assert!(!ready);
    }

    #[test]
    fn stale_generation_cannot_resolve_a_reused_slot_even_at_its_deadline() {
        let mut original = Registration::pending(WAIT, DEADLINE);
        let mut ready = false;
        assert_eq!(
            original.advance(WAIT, Action::Cancel, Tick(9), &mut ready),
            Ok(Progress::Committed(Outcome::Cancelled))
        );

        let replacement_id = WaitId {
            generation: 2,
            ..WAIT
        };
        let mut replacement = Registration::pending(replacement_id, Tick(12));
        ready = true;
        for action in [Action::Ready, Action::Cancel, Action::Expire] {
            assert_eq!(
                replacement.advance(WAIT, action, Tick(12), &mut ready),
                Err(Refusal::StaleWait)
            );
            assert!(ready);
            assert_eq!(replacement.terminal, None);
        }
        assert_eq!(
            replacement.advance(replacement_id, Action::Ready, Tick(12), &mut ready),
            Ok(Progress::Committed(Outcome::TimedOut))
        );
        assert!(ready);
        assert_eq!(original.terminal, Some(Outcome::Cancelled));
    }

    #[test]
    fn timed_out_registration_leaves_event_usable_by_next_wait() {
        let mut event = Event::new(EventResetMode::Automatic, false);
        let mut original = Registration::pending(WAIT, DEADLINE);
        assert_eq!(
            original.advance_with_acquire(WAIT, Action::Ready, Tick(9), || event.try_acquire()),
            Ok(Progress::Pending)
        );
        assert_eq!(
            original.advance_with_acquire(WAIT, Action::Expire, DEADLINE, || event.try_acquire()),
            Ok(Progress::Committed(Outcome::TimedOut))
        );
        assert!(!event.set());

        let next_id = WaitId {
            generation: 2,
            ..WAIT
        };
        let mut next = Registration::pending(next_id, Tick(12));
        assert_eq!(
            original.advance_with_acquire(WAIT, Action::Ready, Tick(11), || event.try_acquire()),
            Err(Refusal::AlreadyTerminal(Outcome::TimedOut))
        );
        assert_eq!(
            next.advance_with_acquire(WAIT, Action::Ready, Tick(11), || event.try_acquire()),
            Err(Refusal::StaleWait)
        );
        assert!(event.is_signaled());
        assert_eq!(
            next.advance_with_acquire(next_id, Action::Ready, Tick(11), || event.try_acquire()),
            Ok(Progress::Committed(Outcome::Acquired))
        );
        assert!(!event.is_signaled());
        assert_eq!(original.terminal, Some(Outcome::TimedOut));
    }

    #[test]
    fn one_semaphore_permit_completes_only_one_pending_registration() {
        let other_id = WaitId { slot: 1, ..WAIT };
        let mut first = Registration::pending(WAIT, DEADLINE);
        let mut other = Registration::pending(other_id, DEADLINE);
        let mut semaphore = Semaphore::new(0, NonZeroU32::MIN).unwrap();

        // The fixture chooses the service order, as a serialized owner would.
        let notify = |wait: &mut Registration, id, now, semaphore: &mut Semaphore| {
            wait.advance_with_acquire(id, Action::Ready, now, || semaphore.try_acquire())
        };
        assert_eq!(semaphore.release(NonZeroU32::MIN), Ok(0));
        assert_eq!(
            notify(&mut first, WAIT, Tick(8), &mut semaphore),
            Ok(Progress::Committed(Outcome::Acquired))
        );
        assert_eq!(
            notify(&mut other, other_id, Tick(8), &mut semaphore),
            Ok(Progress::Pending)
        );
        assert_eq!(semaphore.count(), 0);
        assert_eq!(other.terminal, None);

        assert_eq!(semaphore.release(NonZeroU32::MIN), Ok(0));
        assert_eq!(
            notify(&mut first, WAIT, Tick(9), &mut semaphore),
            Err(Refusal::AlreadyTerminal(Outcome::Acquired))
        );
        assert_eq!(semaphore.count(), 1);
        assert_eq!(
            notify(&mut other, other_id, Tick(9), &mut semaphore),
            Ok(Progress::Committed(Outcome::Acquired))
        );
        assert_eq!(
            notify(&mut other, other_id, Tick(9), &mut semaphore),
            Err(Refusal::AlreadyTerminal(Outcome::Acquired))
        );
        assert_eq!(semaphore.count(), 0);
    }

    #[test]
    fn cancelled_registration_preserves_shared_semaphore_permit_for_peer() {
        let peer_id = WaitId { slot: 1, ..WAIT };
        let mut cancelled = Registration::pending(WAIT, DEADLINE);
        let mut peer = Registration::pending(peer_id, DEADLINE);
        let mut semaphore = Semaphore::new(0, NonZeroU32::MIN).unwrap();

        assert_eq!(
            cancelled.advance_with_acquire(WAIT, Action::Cancel, Tick(8), || {
                semaphore.try_acquire()
            }),
            Ok(Progress::Committed(Outcome::Cancelled))
        );
        assert_eq!(peer.terminal, None);
        assert_eq!(semaphore.release(NonZeroU32::MIN), Ok(0));

        assert_eq!(
            cancelled
                .advance_with_acquire(WAIT, Action::Ready, Tick(9), || { semaphore.try_acquire() }),
            Err(Refusal::AlreadyTerminal(Outcome::Cancelled))
        );
        assert_eq!(semaphore.count(), 1);
        assert_eq!(
            peer.advance_with_acquire(peer_id, Action::Ready, Tick(9), || semaphore.try_acquire()),
            Ok(Progress::Committed(Outcome::Acquired))
        );
        assert_eq!(semaphore.count(), 0);
        assert_eq!(cancelled.terminal, Some(Outcome::Cancelled));
    }

    #[test]
    fn presignaled_manual_event_survives_pending_and_completed_wait_all() {
        let mut event = Event::new(EventResetMode::Manual, true);
        let two_permits = NonZeroU32::new(2).unwrap();
        let mut semaphore = Semaphore::new(0, two_permits).unwrap();
        let mut wait = Registration::pending(WAIT, DEADLINE);

        let notify =
            |wait: &mut Registration, now, event: &mut Event, semaphore: &mut Semaphore| {
                wait.advance_with_acquire(WAIT, Action::Ready, now, || {
                    if !event.is_signaled() || semaphore.count() == 0 {
                        return false;
                    }
                    assert!(event.try_acquire());
                    assert!(semaphore.try_acquire());
                    true
                })
            };
        assert_eq!(
            notify(&mut wait, Tick(7), &mut event, &mut semaphore),
            Ok(Progress::Pending)
        );
        assert!(event.is_signaled());
        assert_eq!(semaphore.count(), 0);

        assert_eq!(semaphore.release(two_permits), Ok(0));
        assert_eq!(
            notify(&mut wait, Tick(8), &mut event, &mut semaphore),
            Ok(Progress::Committed(Outcome::Acquired))
        );
        assert!(event.is_signaled());
        assert_eq!(semaphore.count(), 1);

        assert_eq!(
            notify(&mut wait, Tick(9), &mut event, &mut semaphore),
            Err(Refusal::AlreadyTerminal(Outcome::Acquired))
        );
        assert!(event.is_signaled());
        assert_eq!(semaphore.count(), 1);
    }

    #[test]
    fn manual_event_satisfies_two_pending_waits_before_reset() {
        let mut event = Event::new(EventResetMode::Manual, false);
        let peer_id = WaitId { slot: 1, ..WAIT };
        let mut first = Registration::pending(WAIT, DEADLINE);
        let mut peer = Registration::pending(peer_id, DEADLINE);

        assert!(!event.set());
        assert_eq!(
            first.advance_with_acquire(WAIT, Action::Ready, Tick(7), || event.try_acquire()),
            Ok(Progress::Committed(Outcome::Acquired))
        );
        assert_eq!(
            peer.advance_with_acquire(peer_id, Action::Ready, Tick(8), || event.try_acquire()),
            Ok(Progress::Committed(Outcome::Acquired))
        );
        assert!(event.reset());

        let late_id = WaitId { slot: 2, ..WAIT };
        let mut late = Registration::pending(late_id, DEADLINE);
        assert_eq!(
            late.advance_with_acquire(late_id, Action::Ready, Tick(9), || event.try_acquire()),
            Ok(Progress::Pending)
        );
        assert_eq!(first.terminal, Some(Outcome::Acquired));
        assert_eq!(peer.terminal, Some(Outcome::Acquired));
        assert!(!event.is_signaled());
    }
}
