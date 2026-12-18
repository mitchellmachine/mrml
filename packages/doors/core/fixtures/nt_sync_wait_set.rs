//! Immediate NT wait-set fixture using the published event and semaphore state.
#![forbid(unsafe_code)]

#[cfg(test)]
mod tests {
    use core::num::NonZeroU32;

    use mrml_windows_compat::nt_sync::{Event, EventResetMode, Semaphore};

    const MAX_WAIT_OBJECTS: usize = 4;

    enum Object {
        Event(Event),
        Semaphore(Semaphore),
    }

    impl Object {
        fn ready(&self) -> bool {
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
            assert!(acquired, "exclusive borrow preserves validated readiness");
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
        AllAcquired,
        WouldBlock,
    }

    #[derive(Debug, Eq, PartialEq)]
    enum Refusal {
        InvalidCount,
        UnknownObject,
        DuplicateObject,
    }

    // An index is the identity of one already-resolved object in this private
    // fixture. The fixture table has no handle admission or slot reuse.
    fn wait_now(
        objects: &mut [Object],
        order: &[usize],
        mode: WaitMode,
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
                    if objects[index].ready() {
                        objects[index].acquire_ready();
                        return Ok(WaitResult::AnyAcquired(position));
                    }
                }
                Ok(WaitResult::WouldBlock)
            }
            WaitMode::All => {
                if !order.iter().all(|&index| objects[index].ready()) {
                    return Ok(WaitResult::WouldBlock);
                }
                // Every entry is distinct and the exclusive table borrow spans
                // both passes. Acquiring one entry cannot invalidate another.
                for &index in order {
                    objects[index].acquire_ready();
                }
                Ok(WaitResult::AllAcquired)
            }
        }
    }

    #[derive(Debug, Eq, PartialEq)]
    enum State {
        Signal(bool),
        Count(u32),
    }

    fn snapshot<const N: usize>(objects: &[Object; N]) -> [State; N] {
        core::array::from_fn(|index| match &objects[index] {
            Object::Event(event) => State::Signal(event.is_signaled()),
            Object::Semaphore(semaphore) => State::Count(semaphore.count()),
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
}
