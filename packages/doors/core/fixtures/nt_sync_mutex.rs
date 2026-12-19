//! Inert recursive mutex transitions for the Doors NT ownership contract.
#![forbid(unsafe_code)]

#[cfg(test)]
pub(crate) mod tests {
    use core::num::NonZeroU32;

    #[derive(Clone, Copy, Debug, Eq, PartialEq)]
    pub(crate) struct FixtureTask {
        runtime: u64,
        slot: u32,
        generation: u32,
    }

    pub(crate) const OWNER: FixtureTask = FixtureTask {
        runtime: 1,
        slot: 0,
        generation: 1,
    };
    pub(crate) const OWNER_REPLACEMENT: FixtureTask = FixtureTask {
        generation: 2,
        ..OWNER
    };
    pub(crate) const PEER: FixtureTask = FixtureTask { slot: 1, ..OWNER };
    const NEXT: FixtureTask = FixtureTask { slot: 2, ..OWNER };

    #[derive(Clone, Copy)]
    pub(crate) enum FixtureLifecycle {
        CommittedRetirement(FixtureTask),
        RetirementNotCommitted,
        LiveDetach,
    }

    #[derive(Debug, Eq, PartialEq)]
    pub(crate) enum Acquisition {
        Acquired,
        AcquiredAbandoned,
        WouldBlock,
        RecursionLimit,
    }

    #[derive(Debug, Eq, PartialEq)]
    pub(crate) struct NotOwner;

    #[derive(Clone, Copy, Debug, Eq, PartialEq)]
    pub(crate) enum MutexState {
        Free,
        Owned {
            owner: FixtureTask,
            depth: NonZeroU32,
        },
        Abandoned,
    }

    impl MutexState {
        pub(crate) fn try_acquire(&mut self, caller: FixtureTask) -> Acquisition {
            match self {
                Self::Free | Self::Abandoned => {
                    let outcome = if matches!(self, Self::Abandoned) {
                        Acquisition::AcquiredAbandoned
                    } else {
                        Acquisition::Acquired
                    };
                    *self = Self::Owned {
                        owner: caller,
                        depth: NonZeroU32::MIN,
                    };
                    outcome
                }
                Self::Owned { owner, depth } if *owner == caller => {
                    let Some(incremented) = depth.checked_add(1) else {
                        return Acquisition::RecursionLimit;
                    };
                    *depth = incremented;
                    Acquisition::Acquired
                }
                Self::Owned { .. } => Acquisition::WouldBlock,
            }
        }

        pub(crate) fn release(&mut self, caller: FixtureTask) -> Result<NonZeroU32, NotOwner> {
            let Self::Owned { owner, depth } = self else {
                return Err(NotOwner);
            };
            if *owner != caller {
                return Err(NotOwner);
            }
            let previous = *depth;
            if let Some(remaining) = NonZeroU32::new(previous.get() - 1) {
                *depth = remaining;
            } else {
                *self = Self::Free;
            }
            Ok(previous)
        }

        pub(crate) fn observe_lifecycle(&mut self, event: FixtureLifecycle) -> bool {
            let FixtureLifecycle::CommittedRetirement(retired) = event else {
                return false;
            };
            if matches!(self, Self::Owned { owner, .. } if *owner == retired) {
                *self = Self::Abandoned;
                return true;
            }
            false
        }
    }

    #[test]
    fn only_exact_live_owner_can_recurse_or_release() {
        let mut mutex = MutexState::Free;
        assert_eq!(mutex.try_acquire(OWNER), Acquisition::Acquired);
        assert_eq!(mutex.try_acquire(OWNER), Acquisition::Acquired);
        assert_eq!(mutex.try_acquire(PEER), Acquisition::WouldBlock);
        assert_eq!(mutex.release(PEER), Err(NotOwner));
        assert_eq!(
            mutex,
            MutexState::Owned {
                owner: OWNER,
                depth: NonZeroU32::new(2).unwrap(),
            }
        );
    }

    #[test]
    fn final_release_allows_normal_peer_acquisition() {
        let mut mutex = MutexState::Free;
        assert_eq!(mutex.release(OWNER), Err(NotOwner));
        assert_eq!(mutex.try_acquire(OWNER), Acquisition::Acquired);
        assert_eq!(mutex.try_acquire(OWNER), Acquisition::Acquired);
        assert_eq!(mutex.release(OWNER).unwrap().get(), 2);
        assert_eq!(mutex.try_acquire(PEER), Acquisition::WouldBlock);
        assert_eq!(mutex.release(OWNER).unwrap().get(), 1);
        assert_eq!(mutex.try_acquire(PEER), Acquisition::Acquired);
        assert_eq!(mutex.release(PEER).unwrap().get(), 1);
    }

    #[test]
    fn recursion_limit_preserves_the_owner_and_depth() {
        let mut mutex = MutexState::Owned {
            owner: OWNER,
            depth: NonZeroU32::new(u32::MAX - 1).unwrap(),
        };
        assert_eq!(mutex.try_acquire(OWNER), Acquisition::Acquired);
        assert_eq!(mutex.try_acquire(OWNER), Acquisition::RecursionLimit);
        assert_eq!(mutex.try_acquire(PEER), Acquisition::WouldBlock);
        assert_eq!(mutex.release(OWNER), Ok(NonZeroU32::MAX));
    }

    #[test]
    fn committed_retirement_discards_depth_and_marks_one_acquisition() {
        let mut mutex = MutexState::Free;
        assert_eq!(mutex.try_acquire(OWNER), Acquisition::Acquired);
        assert_eq!(mutex.try_acquire(OWNER), Acquisition::Acquired);
        assert!(mutex.observe_lifecycle(FixtureLifecycle::CommittedRetirement(OWNER)));
        assert_eq!(mutex.release(OWNER), Err(NotOwner));
        assert_eq!(mutex.try_acquire(PEER), Acquisition::AcquiredAbandoned);
        assert_eq!(mutex.try_acquire(NEXT), Acquisition::WouldBlock);
        assert_eq!(mutex.release(PEER).unwrap().get(), 1);
        assert_eq!(mutex.try_acquire(NEXT), Acquisition::Acquired);
    }

    #[test]
    fn stale_sibling_and_replayed_retirements_cannot_abandon_new_owner() {
        let mut mutex = MutexState::Free;
        let reused_slot = OWNER_REPLACEMENT;
        let other_runtime = FixtureTask {
            runtime: 2,
            ..OWNER
        };
        assert_eq!(mutex.try_acquire(OWNER), Acquisition::Acquired);
        for different in [PEER, reused_slot, other_runtime] {
            assert!(!mutex.observe_lifecycle(FixtureLifecycle::CommittedRetirement(different)));
        }
        assert_eq!(mutex.try_acquire(reused_slot), Acquisition::WouldBlock);
        let retirement = FixtureLifecycle::CommittedRetirement(OWNER);
        assert!(mutex.observe_lifecycle(retirement));
        assert_eq!(
            mutex.try_acquire(reused_slot),
            Acquisition::AcquiredAbandoned
        );
        assert!(!mutex.observe_lifecycle(retirement));
        assert_eq!(mutex.release(reused_slot).unwrap().get(), 1);
    }

    #[test]
    fn uncommitted_retirement_and_live_detach_preserve_mutex_state() {
        let mut mutex = MutexState::Free;
        assert!(!mutex.observe_lifecycle(FixtureLifecycle::CommittedRetirement(PEER)));
        assert_eq!(mutex, MutexState::Free);
        assert_eq!(mutex.try_acquire(OWNER), Acquisition::Acquired);
        // Neither a failed retirement nor a live transfer commits task death.
        for event in [
            FixtureLifecycle::RetirementNotCommitted,
            FixtureLifecycle::LiveDetach,
        ] {
            assert!(!mutex.observe_lifecycle(event));
            assert_eq!(mutex.try_acquire(PEER), Acquisition::WouldBlock);
        }
        assert_eq!(mutex.release(OWNER).unwrap().get(), 1);
        assert_eq!(mutex.try_acquire(PEER), Acquisition::Acquired);
    }
}
