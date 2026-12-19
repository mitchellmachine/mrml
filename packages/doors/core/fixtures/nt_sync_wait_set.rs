//! Immediate NT wait-set fixture using published primitives and an inert mutex.
#![forbid(unsafe_code)]

#[cfg(test)]
mod nt_sync_mutex;

#[cfg(test)]
mod tests {
    use core::num::NonZeroU32;

    use super::nt_sync_mutex::tests::{
        Acquisition, FixtureLifecycle, FixtureTask, MutexState, OWNER, OWNER_REPLACEMENT, PEER,
    };
    use mrml_windows_compat::nt_sync::{Event, EventResetMode, Semaphore};

    const MAX_WAIT_OBJECTS: usize = 4;

    enum Object {
        Event(Event),
        Semaphore(Semaphore),
        Mutex(MutexState),
    }

    impl Object {
        fn ready(&self, waiter: FixtureTask) -> bool {
            match self {
                Self::Event(event) => event.is_signaled(),
                Self::Semaphore(semaphore) => semaphore.count() != 0,
                Self::Mutex(mutex) => {
                    // Check the exact acquisition on a copy of this inert state.
                    let mut prospective = *mutex;
                    matches!(
                        prospective.try_acquire(waiter),
                        Acquisition::Acquired | Acquisition::AcquiredAbandoned
                    )
                }
            }
        }

        // Reports whether the committed acquisition consumed abandonment.
        fn acquire_ready(&mut self, waiter: FixtureTask) -> bool {
            let acquired = match self {
                Self::Event(event) => event.try_acquire(),
                Self::Semaphore(semaphore) => semaphore.try_acquire(),
                Self::Mutex(mutex) => match mutex.try_acquire(waiter) {
                    Acquisition::Acquired => return false,
                    Acquisition::AcquiredAbandoned => return true,
                    Acquisition::WouldBlock | Acquisition::RecursionLimit => false,
                },
            };
            assert!(acquired, "exclusive borrow preserves validated readiness");
            false
        }
    }

    #[derive(Clone, Copy)]
    enum WaitMode {
        Any,
        All,
    }

    #[derive(Debug, Eq, PartialEq)]
    enum WaitResult {
        AnyAcquired(usize),
        AnyAcquiredAbandoned(usize),
        AllAcquired,
        AllAcquiredAbandoned { first_index: usize },
        WouldBlock,
    }

    #[derive(Debug, Eq, PartialEq)]
    enum Refusal {
        InvalidCount,
        UnknownObject,
        DuplicateObject,
    }

    fn wait_now(
        objects: &mut [Object],
        order: &[usize],
        mode: WaitMode,
    ) -> Result<WaitResult, Refusal> {
        wait_now_for(objects, order, mode, PEER)
    }

    // An index names one already-resolved object in this private fixture table.
    // Both passes use the same modeled task incarnation.
    fn wait_now_for(
        objects: &mut [Object],
        order: &[usize],
        mode: WaitMode,
        waiter: FixtureTask,
    ) -> Result<WaitResult, Refusal> {
        if order.is_empty() || order.len() > MAX_WAIT_OBJECTS {
            return Err(Refusal::InvalidCount);
        }
        for (position, &index) in order.iter().enumerate() {
            if index >= objects.len() {
                return Err(Refusal::UnknownObject);
            }
            if order[..position].contains(&index) {
                return Err(Refusal::DuplicateObject);
            }
        }

        match mode {
            WaitMode::Any => {
                for (position, &index) in order.iter().enumerate() {
                    if objects[index].ready(waiter) {
                        return Ok(if objects[index].acquire_ready(waiter) {
                            WaitResult::AnyAcquiredAbandoned(position)
                        } else {
                            WaitResult::AnyAcquired(position)
                        });
                    }
                }
                Ok(WaitResult::WouldBlock)
            }
            WaitMode::All => {
                if !order.iter().all(|&index| objects[index].ready(waiter)) {
                    return Ok(WaitResult::WouldBlock);
                }
                // Every entry is distinct and the exclusive table borrow spans
                // both passes. Acquiring one entry cannot invalidate another.
                let mut first_abandoned = None;
                for (position, &index) in order.iter().enumerate() {
                    if objects[index].acquire_ready(waiter) && first_abandoned.is_none() {
                        first_abandoned = Some(position);
                    }
                }
                Ok(match first_abandoned {
                    Some(first_index) => WaitResult::AllAcquiredAbandoned { first_index },
                    None => WaitResult::AllAcquired,
                })
            }
        }
    }

    #[derive(Debug, Eq, PartialEq)]
    enum State {
        Signal(bool),
        Count(u32),
        Mutex(MutexState),
    }

    fn snapshot<const N: usize>(objects: &[Object; N]) -> [State; N] {
        core::array::from_fn(|index| match &objects[index] {
            Object::Event(event) => State::Signal(event.is_signaled()),
            Object::Semaphore(semaphore) => State::Count(semaphore.count()),
            Object::Mutex(mutex) => State::Mutex(*mutex),
        })
    }

    fn automatic(signaled: bool) -> Object {
        Object::Event(Event::new(EventResetMode::Automatic, signaled))
    }

    fn semaphore(count: u32) -> Object {
        Object::Semaphore(Semaphore::new(count, NonZeroU32::new(2).unwrap()).unwrap())
    }

    #[test]
    fn wait_any_uses_request_order_and_only_consumes_the_chosen_object() {
        let mut objects = [automatic(true), automatic(false), semaphore(2)];
        assert_eq!(
            wait_now(&mut objects, &[1, 2, 0], WaitMode::Any),
            Ok(WaitResult::AnyAcquired(1))
        );
        assert_eq!(
            snapshot(&objects),
            [State::Signal(true), State::Signal(false), State::Count(1)]
        );

        assert_eq!(
            wait_now(&mut objects, &[1, 0, 2], WaitMode::Any),
            Ok(WaitResult::AnyAcquired(1))
        );
        assert_eq!(
            snapshot(&objects),
            [State::Signal(false), State::Signal(false), State::Count(1)]
        );
    }

    #[test]
    fn wait_any_reports_abandonment_only_for_the_selected_mutex() {
        let mut mutex = MutexState::Free;
        assert_eq!(mutex.try_acquire(OWNER), Acquisition::Acquired);
        assert!(mutex.observe_lifecycle(FixtureLifecycle::CommittedRetirement(OWNER)));
        let mut objects = [automatic(true), Object::Mutex(mutex)];

        assert_eq!(
            wait_now(&mut objects, &[0, 1], WaitMode::Any),
            Ok(WaitResult::AnyAcquired(0))
        );
        assert_eq!(
            snapshot(&objects),
            [State::Signal(false), State::Mutex(MutexState::Abandoned)]
        );

        let Object::Event(event) = &mut objects[0] else {
            unreachable!();
        };
        assert!(!event.set());
        assert_eq!(
            wait_now(&mut objects, &[1, 0], WaitMode::Any),
            Ok(WaitResult::AnyAcquiredAbandoned(0))
        );
        assert_eq!(
            snapshot(&objects),
            [
                State::Signal(true),
                State::Mutex(MutexState::Owned {
                    owner: PEER,
                    depth: NonZeroU32::MIN,
                }),
            ]
        );
    }

    #[test]
    fn wait_all_preserves_every_object_until_the_entire_set_can_commit() {
        let mut objects = [
            automatic(true),
            Object::Event(Event::new(EventResetMode::Manual, true)),
            semaphore(0),
            semaphore(2),
        ];
        let before = snapshot(&objects);
        assert_eq!(
            wait_now(&mut objects, &[0, 1, 3, 2], WaitMode::All),
            Ok(WaitResult::WouldBlock)
        );
        assert_eq!(snapshot(&objects), before);

        let Object::Semaphore(blocked) = &mut objects[2] else {
            unreachable!();
        };
        assert_eq!(blocked.release(NonZeroU32::MIN), Ok(0));
        assert_eq!(
            wait_now(&mut objects, &[0, 1, 3, 2], WaitMode::All),
            Ok(WaitResult::AllAcquired)
        );
        assert_eq!(
            snapshot(&objects),
            [
                State::Signal(false),
                State::Signal(true),
                State::Count(0),
                State::Count(1),
            ]
        );
    }

    #[test]
    fn wait_all_preserves_ready_members_at_mutex_recursion_limit() {
        let at_limit = MutexState::Owned {
            owner: PEER,
            depth: NonZeroU32::MAX,
        };
        let mut objects = [automatic(true), semaphore(2), Object::Mutex(at_limit)];
        let order = [0, 1, 2];
        let before = snapshot(&objects);
        assert_eq!(
            wait_now(&mut objects, &order, WaitMode::All),
            Ok(WaitResult::WouldBlock)
        );
        assert_eq!(snapshot(&objects), before);

        let Object::Mutex(mutex) = &mut objects[2] else {
            unreachable!();
        };
        assert_eq!(mutex.release(PEER), Ok(NonZeroU32::MAX));
        assert_eq!(
            wait_now(&mut objects, &order, WaitMode::All),
            Ok(WaitResult::AllAcquired)
        );
        assert_eq!(
            snapshot(&objects),
            [
                State::Signal(false),
                State::Count(1),
                State::Mutex(at_limit)
            ]
        );
    }

    #[test]
    fn repeated_object_identity_refuses_both_wait_modes_before_acquisition() {
        let mut objects = [automatic(true), semaphore(2)];
        let before = snapshot(&objects);
        for mode in [WaitMode::Any, WaitMode::All] {
            assert_eq!(
                wait_now(&mut objects, &[0, 1, 0], mode),
                Err(Refusal::DuplicateObject)
            );
            assert_eq!(snapshot(&objects), before);
        }
    }

    #[test]
    fn unknown_later_object_refuses_before_a_ready_first_object_is_consumed() {
        let mut objects = [automatic(true), semaphore(2)];
        let before = snapshot(&objects);
        for mode in [WaitMode::Any, WaitMode::All] {
            assert_eq!(
                wait_now(&mut objects, &[0, 2], mode),
                Err(Refusal::UnknownObject)
            );
            assert_eq!(snapshot(&objects), before);
        }

        // Retry with the original signal and the valid semaphore.
        assert_eq!(
            wait_now(&mut objects, &[0, 1], WaitMode::All),
            Ok(WaitResult::AllAcquired)
        );
        assert_eq!(snapshot(&objects), [State::Signal(false), State::Count(1)]);
    }

    #[test]
    fn invalid_set_size_leaves_all_objects_intact() {
        let mut objects = [
            automatic(true),
            automatic(true),
            automatic(true),
            semaphore(2),
            semaphore(2),
        ];
        let before = snapshot(&objects);
        assert_eq!(
            wait_now(&mut objects, &[], WaitMode::Any),
            Err(Refusal::InvalidCount)
        );
        assert_eq!(
            wait_now(&mut objects, &[0, 1, 2, 3, 4], WaitMode::All),
            Err(Refusal::InvalidCount)
        );
        assert_eq!(snapshot(&objects), before);
    }

    #[test]
    fn wait_all_preserves_abandonment_until_every_member_can_acquire() {
        let mut mutex = MutexState::Free;
        assert_eq!(mutex.try_acquire(OWNER), Acquisition::Acquired);
        assert!(mutex.observe_lifecycle(FixtureLifecycle::CommittedRetirement(OWNER)));
        let mut objects = [
            automatic(true),
            Object::Mutex(mutex),
            semaphore(2),
            semaphore(0),
        ];
        let order = [2, 0, 1, 3];
        let before = [
            State::Signal(true),
            State::Mutex(MutexState::Abandoned),
            State::Count(2),
            State::Count(0),
        ];
        assert_eq!(snapshot(&objects), before);
        assert_eq!(
            wait_now(&mut objects, &order, WaitMode::All),
            Ok(WaitResult::WouldBlock)
        );
        assert_eq!(snapshot(&objects), before);

        let Object::Semaphore(blocked) = &mut objects[3] else {
            unreachable!();
        };
        assert_eq!(blocked.release(NonZeroU32::MIN), Ok(0));
        assert_eq!(
            wait_now(&mut objects, &order, WaitMode::All),
            Ok(WaitResult::AllAcquiredAbandoned { first_index: 2 })
        );
        assert_eq!(
            snapshot(&objects),
            [
                State::Signal(false),
                State::Mutex(MutexState::Owned {
                    owner: PEER,
                    depth: NonZeroU32::MIN,
                }),
                State::Count(1),
                State::Count(0),
            ]
        );

        let Object::Mutex(mutex) = &mut objects[1] else {
            unreachable!();
        };
        assert_eq!(mutex.release(PEER), Ok(NonZeroU32::MIN));
        assert_eq!(mutex.try_acquire(PEER), Acquisition::Acquired);
    }

    #[test]
    fn owner_retirement_unblocks_wait_all_and_commits_abandonment_once() {
        let mut mutex = MutexState::Free;
        assert_eq!(mutex.try_acquire(OWNER), Acquisition::Acquired);
        assert_eq!(mutex.try_acquire(OWNER), Acquisition::Acquired);
        let mut objects = [automatic(true), semaphore(1), Object::Mutex(mutex)];
        let order = [0, 1, 2];

        let held = snapshot(&objects);
        assert_eq!(
            wait_now(&mut objects, &order, WaitMode::All),
            Ok(WaitResult::WouldBlock)
        );
        assert_eq!(snapshot(&objects), held);

        let Object::Mutex(mutex) = &mut objects[2] else {
            unreachable!();
        };
        assert!(mutex.observe_lifecycle(FixtureLifecycle::CommittedRetirement(OWNER)));
        assert_eq!(
            snapshot(&objects),
            [
                State::Signal(true),
                State::Count(1),
                State::Mutex(MutexState::Abandoned)
            ]
        );

        assert_eq!(
            wait_now(&mut objects, &order, WaitMode::All),
            Ok(WaitResult::AllAcquiredAbandoned { first_index: 2 })
        );
        let committed = snapshot(&objects);
        assert_eq!(
            committed,
            [
                State::Signal(false),
                State::Count(0),
                State::Mutex(MutexState::Owned {
                    owner: PEER,
                    depth: NonZeroU32::MIN,
                }),
            ]
        );

        assert_eq!(
            wait_now(&mut objects, &order, WaitMode::All),
            Ok(WaitResult::WouldBlock)
        );
        assert_eq!(snapshot(&objects), committed);
    }

    #[test]
    fn reused_owner_slot_wait_all_requires_a_fresh_mutex_acquisition() {
        let mut mutex = MutexState::Free;
        assert_eq!(mutex.try_acquire(OWNER), Acquisition::Acquired);
        assert_eq!(mutex.try_acquire(OWNER), Acquisition::Acquired);
        let mut objects = [automatic(true), Object::Mutex(mutex)];
        let order = [0, 1];

        // The table still retains the old owner until it observes retirement.
        let before_retirement = snapshot(&objects);
        assert_eq!(
            wait_now_for(&mut objects, &order, WaitMode::All, OWNER_REPLACEMENT),
            Ok(WaitResult::WouldBlock)
        );
        assert_eq!(snapshot(&objects), before_retirement);

        let Object::Mutex(mutex) = &mut objects[1] else {
            unreachable!();
        };
        assert!(mutex.observe_lifecycle(FixtureLifecycle::CommittedRetirement(OWNER)));
        assert_eq!(
            wait_now(&mut objects, &[1], WaitMode::Any),
            Ok(WaitResult::AnyAcquiredAbandoned(0))
        );

        let peer_owned = [
            State::Signal(true),
            State::Mutex(MutexState::Owned {
                owner: PEER,
                depth: NonZeroU32::MIN,
            }),
        ];
        assert_eq!(snapshot(&objects), peer_owned);
        assert_eq!(
            wait_now_for(&mut objects, &order, WaitMode::All, OWNER_REPLACEMENT),
            Ok(WaitResult::WouldBlock)
        );
        assert_eq!(snapshot(&objects), peer_owned);

        let Object::Mutex(mutex) = &mut objects[1] else {
            unreachable!();
        };
        assert_eq!(mutex.release(PEER), Ok(NonZeroU32::MIN));
        assert_eq!(
            wait_now_for(&mut objects, &order, WaitMode::All, OWNER_REPLACEMENT),
            Ok(WaitResult::AllAcquired)
        );
        assert_eq!(
            snapshot(&objects),
            [
                State::Signal(false),
                State::Mutex(MutexState::Owned {
                    owner: OWNER_REPLACEMENT,
                    depth: NonZeroU32::MIN,
                }),
            ]
        );
    }

    #[test]
    fn wait_all_reports_first_abandoned_mutex_in_request_order() {
        let mut objects = [
            Object::Mutex(MutexState::Free),
            automatic(true),
            Object::Mutex(MutexState::Free),
        ];
        for index in [0, 2] {
            let Object::Mutex(mutex) = &mut objects[index] else {
                unreachable!();
            };
            assert_eq!(mutex.try_acquire(OWNER), Acquisition::Acquired);
            assert!(mutex.observe_lifecycle(FixtureLifecycle::CommittedRetirement(OWNER)));
        }

        assert_eq!(
            wait_now(&mut objects, &[1, 2, 0], WaitMode::All),
            Ok(WaitResult::AllAcquiredAbandoned { first_index: 1 })
        );
        let acquired = MutexState::Owned {
            owner: PEER,
            depth: NonZeroU32::MIN,
        };
        assert_eq!(
            snapshot(&objects),
            [
                State::Mutex(acquired),
                State::Signal(false),
                State::Mutex(acquired)
            ]
        );
    }
}
