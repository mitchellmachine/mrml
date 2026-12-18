//! Host-only ownership model for the scheduled secondary watchdog boundary.
//!
//! This models type propagation, not a WHP join, native handle, partition
//! destructor, or cleanup receipt. Observations are supplied only by these
//! tests. The real `PreparedWhpGuest` call path remains unchanged.

mod model {
    pub(super) struct Guest(Box<u8>);

    impl Guest {
        pub(super) fn new(value: u8) -> Self {
            Self(Box::new(value))
        }

        pub(super) fn identity(&self) -> *const u8 {
            self.0.as_ref() as *const u8
        }
    }

    pub(super) struct ReturnedView(Box<u8>);

    impl ReturnedView {
        pub(super) fn new(value: u8) -> Self {
            Self(Box::new(value))
        }

        pub(super) fn identity(&self) -> *const u8 {
            self.0.as_ref() as *const u8
        }
    }

    pub(super) struct PendingJoin(Box<u8>);

    impl PendingJoin {
        pub(super) fn new(value: u8) -> Self {
            Self(Box::new(value))
        }

        pub(super) fn identity(&self) -> *const u8 {
            self.0.as_ref() as *const u8
        }
    }

    pub(super) struct ReturnSlot(Box<u8>);

    impl ReturnSlot {
        pub(super) fn new(value: u8) -> Self {
            Self(Box::new(value))
        }

        pub(super) fn identity(&self) -> *const u8 {
            self.0.as_ref() as *const u8
        }
    }

    pub(super) enum InnerObservation {
        Confirmed(ReturnedView),
        Pending(PendingJoin, ReturnSlot),
        MissingReturn(ReturnSlot),
    }

    pub(super) enum OuterObservation {
        Confirmed(InnerObservation),
        Pending(PendingJoin, ReturnSlot),
    }

    pub(super) struct GuestOwner {
        guest: Guest,
    }

    pub(super) enum Entry {
        Completed(CompletedOwner),
        Pending(PendingOwner),
    }

    impl GuestOwner {
        pub(super) fn new(guest: Guest) -> Self {
            Self { guest }
        }

        pub(super) fn enter(self, outer: OuterObservation) -> Entry {
            match outer {
                OuterObservation::Confirmed(InnerObservation::Confirmed(view)) => {
                    Entry::Completed(CompletedOwner {
                        guest: self.guest,
                        view,
                    })
                }
                OuterObservation::Confirmed(InnerObservation::Pending(join, slot)) => {
                    Entry::Pending(PendingOwner {
                        guest: self.guest,
                        reason: PendingReason::Inner { join, slot },
                    })
                }
                OuterObservation::Confirmed(InnerObservation::MissingReturn(slot)) => {
                    Entry::Pending(PendingOwner {
                        guest: self.guest,
                        reason: PendingReason::MissingReturn(slot),
                    })
                }
                OuterObservation::Pending(join, slot) => Entry::Pending(PendingOwner {
                    guest: self.guest,
                    reason: PendingReason::Outer { join, slot },
                }),
            }
        }
    }

    pub(super) struct CompletedOwner {
        guest: Guest,
        view: ReturnedView,
    }

    pub(super) struct FinishedModel {
        pub(super) guest: Guest,
        pub(super) view: ReturnedView,
    }

    impl CompletedOwner {
        // A modeled type transition, never native teardown or a release proof.
        pub(super) fn finish_model(self) -> FinishedModel {
            FinishedModel {
                guest: self.guest,
                view: self.view,
            }
        }
    }

    enum PendingReason {
        Inner { join: PendingJoin, slot: ReturnSlot },
        Outer { join: PendingJoin, slot: ReturnSlot },
        MissingReturn(ReturnSlot),
    }

    #[must_use = "a pending owner has no finish or retirement transition"]
    pub(super) struct PendingOwner {
        guest: Guest,
        reason: PendingReason,
    }

    #[derive(Debug, Eq, PartialEq)]
    pub(super) enum PendingKind {
        Inner,
        Outer,
        MissingReturn,
    }

    impl PendingOwner {
        pub(super) fn identity(&self) -> *const u8 {
            self.guest.identity()
        }

        pub(super) fn reason(&self) -> (PendingKind, Option<*const u8>, *const u8) {
            match &self.reason {
                PendingReason::Inner { join, slot } => {
                    (PendingKind::Inner, Some(join.identity()), slot.identity())
                }
                PendingReason::Outer { join, slot } => {
                    (PendingKind::Outer, Some(join.identity()), slot.identity())
                }
                PendingReason::MissingReturn(slot) => {
                    (PendingKind::MissingReturn, None, slot.identity())
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::model::{
        Entry, Guest, GuestOwner, InnerObservation, OuterObservation, PendingJoin, PendingKind,
        ReturnSlot, ReturnedView,
    };

    #[test]
    fn both_joins_confirmed_return_the_same_guest_and_view() {
        let guest = Guest::new(1);
        let guest_identity = guest.identity();
        let view = ReturnedView::new(2);
        let view_identity = view.identity();
        let entered = GuestOwner::new(guest).enter(OuterObservation::Confirmed(
            InnerObservation::Confirmed(view),
        ));
        let Entry::Completed(ready) = entered else {
            panic!("both modeled joins confirmed");
        };
        let finished = ready.finish_model();
        assert_eq!(finished.guest.identity(), guest_identity);
        assert_eq!(finished.view.identity(), view_identity);
    }

    #[test]
    fn inner_pending_retains_the_original_guest_join_and_return_slot() {
        let guest = Guest::new(3);
        let guest_identity = guest.identity();
        let join = PendingJoin::new(4);
        let join_identity = join.identity();
        let slot = ReturnSlot::new(5);
        let slot_identity = slot.identity();
        let entered = GuestOwner::new(guest).enter(OuterObservation::Confirmed(
            InnerObservation::Pending(join, slot),
        ));
        let Entry::Pending(pending) = entered else {
            panic!("inner modeled join is unresolved");
        };
        assert_eq!(pending.identity(), guest_identity);
        assert_eq!(
            pending.reason(),
            (PendingKind::Inner, Some(join_identity), slot_identity)
        );
        // PendingOwner deliberately has no finish_model or retire method.
    }

    #[test]
    fn outer_pending_retains_the_original_guest_join_and_result_slot() {
        let guest = Guest::new(6);
        let guest_identity = guest.identity();
        let join = PendingJoin::new(7);
        let join_identity = join.identity();
        let slot = ReturnSlot::new(8);
        let slot_identity = slot.identity();
        let entered = GuestOwner::new(guest).enter(OuterObservation::Pending(join, slot));
        let Entry::Pending(pending) = entered else {
            panic!("outer modeled join is unresolved");
        };
        assert_eq!(pending.identity(), guest_identity);
        assert_eq!(
            pending.reason(),
            (PendingKind::Outer, Some(join_identity), slot_identity)
        );
    }

    #[test]
    fn confirmed_join_without_returned_view_stays_pending() {
        let guest = Guest::new(9);
        let guest_identity = guest.identity();
        let slot = ReturnSlot::new(10);
        let slot_identity = slot.identity();
        let entered = GuestOwner::new(guest).enter(OuterObservation::Confirmed(
            InnerObservation::MissingReturn(slot),
        ));
        let Entry::Pending(pending) = entered else {
            panic!("missing exact view cannot finish");
        };
        assert_eq!(pending.identity(), guest_identity);
        assert_eq!(
            pending.reason(),
            (PendingKind::MissingReturn, None, slot_identity)
        );
    }
}
