//! Internal transaction over exactly two VM-local slot-zero updates.
pub(super) struct SlotPair<R> {
    // A failed or interrupted update may have made the slot visible.
    pending: [bool; 2],
    resources: Option<R>,
}

impl<R> SlotPair<R> {
    pub(super) fn new(resources: R) -> Self {
        Self { pending: [false; 2], resources: Some(resources) }
    }

    pub(super) fn install<E>(&mut self, mut update: impl FnMut(&R, usize) -> Result<(), E>) -> Result<(), E> {
        let held = self.resources.as_ref().expect("transaction holds both members");
        for index in 0..2 {
            self.pending[index] = true;
            update(held, index)?;
        }
        Ok(())
    }

    pub(super) fn withdraw<E>(&mut self, mut detach: impl FnMut(&R, usize) -> Result<(), E>) -> Result<(), E> {
        let held = self.resources.as_ref().expect("transaction holds both members");
        let mut first_error = None;
        for index in (0..2).rev() {
            if self.pending[index] {
                match detach(held, index) {
                    Ok(()) => self.pending[index] = false,
                    Err(error) => { first_error.get_or_insert(error); }
                }
            }
        }
        first_error.map_or(Ok(()), Err)
    }
}

impl<R> Drop for SlotPair<R> {
    fn drop(&mut self) {
        if self.pending.contains(&true) {
            // No positive detach for every attempted update. This also covers
            // unwind during a callback. Never drop backing or its charge here.
            core::mem::forget(self.resources.take());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use core::cell::Cell;

    struct Charge<'a>(&'a Cell<usize>);
    impl Drop for Charge<'_> {
        fn drop(&mut self) { self.0.set(self.0.get() + 1); }
    }

    #[test]
    fn second_refusal_retains_both_owners_until_the_last_detach() {
        let released = Cell::new(0);
        let mut pair = SlotPair::new([Charge(&released), Charge(&released)]);
        let mut installs = 0;
        assert_eq!(pair.install(|_, index| {
            assert_eq!(index, installs);
            installs += 1;
            if index == 1 { Err("second refused") } else { Ok(()) }
        }), Err("second refused"));
        assert_eq!(installs, 2);
        let mut removals = 0;
        assert_eq!(pair.withdraw(|_, index| {
            assert_eq!(index, 1 - removals);
            removals += 1;
            if index == 0 { Err("uncertain") } else { Ok(()) }
        }), Err("uncertain"));
        assert_eq!(removals, 2);
        assert_eq!(released.get(), 0);
        pair.withdraw(|_, index| { assert_eq!(index, 0); Ok::<_, ()>(()) }).unwrap();
        drop(pair);
        assert_eq!(released.get(), 2);
    }

    #[test]
    fn abandoning_an_uncertain_detach_quarantines_both_owners() {
        let released = Cell::new(0);
        let mut pair = SlotPair::new([Charge(&released), Charge(&released)]);
        pair.install(|_, _| Ok::<_, ()>(())).unwrap();
        assert!(pair.withdraw(|_, i| if i == 1 { Err(()) } else { Ok(()) }).is_err());
        drop(pair);
        assert_eq!(released.get(), 0);
    }
}
