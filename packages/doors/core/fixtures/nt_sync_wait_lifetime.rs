//! Inert wait-grant and object lifetime checks for the Doors NT personality.
#![forbid(unsafe_code)]

#[cfg(test)]
mod tests {
    const MAX_WAIT_GRANTS: usize = 2;
    const MAX_REGISTRATIONS: usize = 2;

    #[derive(Clone, Copy, Debug, Eq, PartialEq)]
    struct GrantId(usize);

    #[derive(Clone, Copy, Debug, Eq, PartialEq)]
    struct ObjectId {
        slot: usize,
        incarnation: u32,
    }

    #[derive(Clone, Copy, Debug, Eq, PartialEq)]
    struct WaitId {
        slot: usize,
        generation: u32,
    }

    const PRIMARY: GrantId = GrantId(0);
    const ALIAS: GrantId = GrantId(1);
    const PEER: GrantId = GrantId(2);
    const SHARED_OBJECT: ObjectId = ObjectId {
        slot: 0,
        incarnation: 1,
    };
    const PEER_OBJECT: ObjectId = ObjectId {
        slot: 1,
        incarnation: 1,
    };

    #[derive(Clone, Copy, Debug, Eq, PartialEq)]
    struct WaitReference {
        grant: GrantId,
        object: ObjectId,
    }

    #[derive(Clone, Copy, Debug, Eq, PartialEq)]
    enum Wait {
        Unused,
        Pending([Option<WaitReference>; MAX_WAIT_GRANTS]),
        Cancelled,
    }

    #[derive(Clone, Copy, Debug, Eq, PartialEq)]
    struct WaitSlot {
        generation: u32,
        state: Wait,
    }

    impl WaitSlot {
        const EMPTY: Self = Self {
            generation: 1,
            state: Wait::Unused,
        };
    }

    #[derive(Debug, Eq, PartialEq)]
    enum Refusal {
        InvalidSetSize,
        UnknownGrant,
        StaleObject,
        DuplicateObject,
        RegistrationCapacity,
        StaleWait,
        WaitNotPending,
        ObjectNotRegistered,
        WaitNotCancelled,
        RegistrationGenerationExhausted,
    }

    #[derive(Debug, Eq, PartialEq)]
    struct FixtureOwner {
        // These three grant records are fixture data. Their recorded objects
        // are checked against the live slots under the same owner borrow.
        grants: [Option<ObjectId>; 3],
        objects: [ObjectId; 2],
        waits: [WaitSlot; MAX_REGISTRATIONS],
    }

    impl FixtureOwner {
        fn new() -> Self {
            Self {
                grants: [Some(SHARED_OBJECT), Some(SHARED_OBJECT), Some(PEER_OBJECT)],
                objects: [SHARED_OBJECT, PEER_OBJECT],
                waits: [WaitSlot::EMPTY; MAX_REGISTRATIONS],
            }
        }

        fn queue_wait(&mut self, grants: &[GrantId]) -> Result<WaitId, Refusal> {
            if grants.is_empty() || grants.len() > MAX_WAIT_GRANTS {
                return Err(Refusal::InvalidSetSize);
            }
            let mut references: [Option<WaitReference>; MAX_WAIT_GRANTS] = [None; MAX_WAIT_GRANTS];
            for (position, &grant) in grants.iter().enumerate() {
                let object = self
                    .grants
                    .get(grant.0)
                    .copied()
                    .flatten()
                    .ok_or(Refusal::UnknownGrant)?;
                if self.objects.get(object.slot) != Some(&object) {
                    return Err(Refusal::StaleObject);
                }
                if references[..position]
                    .iter()
                    .flatten()
                    .any(|reference| reference.object == object)
                {
                    return Err(Refusal::DuplicateObject);
                }
                references[position] = Some(WaitReference { grant, object });
            }
            let (slot, wait) = self
                .waits
                .iter_mut()
                .enumerate()
                .find(|(_, wait)| wait.state == Wait::Unused)
                .ok_or(Refusal::RegistrationCapacity)?;
            wait.state = Wait::Pending(references);
            Ok(WaitId {
                slot,
                generation: wait.generation,
            })
        }

        fn wait_slot_mut(&mut self, id: WaitId) -> Result<&mut WaitSlot, Refusal> {
            self.waits
                .get_mut(id.slot)
                .filter(|wait| wait.generation == id.generation && wait.state != Wait::Unused)
                .ok_or(Refusal::StaleWait)
        }

        fn cancel_wait(&mut self, id: WaitId) -> Result<(), Refusal> {
            let wait = self.wait_slot_mut(id)?;
            if !matches!(wait.state, Wait::Pending(_)) {
                return Err(Refusal::WaitNotPending);
            }
            wait.state = Wait::Cancelled;
            Ok(())
        }

        // Check readiness eligibility under the same fixture owner borrow.
        // This check grants no acquisition and publishes no completion.
        fn validate_ready_reference(
            &mut self,
            id: WaitId,
            object: ObjectId,
        ) -> Result<(), Refusal> {
            let Wait::Pending(references) = self.wait_slot_mut(id)?.state else {
                return Err(Refusal::WaitNotPending);
            };
            if self.objects.get(object.slot) != Some(&object) {
                return Err(Refusal::StaleObject);
            }
            if !references
                .iter()
                .flatten()
                .any(|entry| entry.object == object)
            {
                return Err(Refusal::ObjectNotRegistered);
            }
            Ok(())
        }

        // The exact cancelled generation stays occupied until retirement.
        fn retire_cancelled(&mut self, id: WaitId) -> Result<(), Refusal> {
            let wait = self.wait_slot_mut(id)?;
            if wait.state != Wait::Cancelled {
                return Err(Refusal::WaitNotCancelled);
            }
            wait.generation = wait
                .generation
                .checked_add(1)
                .ok_or(Refusal::RegistrationGenerationExhausted)?;
            wait.state = Wait::Unused;
            Ok(())
        }

        // A modeled close removes the same record as an explicit revocation.
        // Only registrations that retained that exact grant are cancelled.
        fn revoke_grant(
            &mut self,
            grant: GrantId,
        ) -> Result<[Option<WaitId>; MAX_REGISTRATIONS], Refusal> {
            self.grants
                .get_mut(grant.0)
                .and_then(Option::take)
                .ok_or(Refusal::UnknownGrant)?;

            let mut cancelled = [None; MAX_REGISTRATIONS];
            for (slot, wait) in self.waits.iter_mut().enumerate() {
                let Wait::Pending(references) = &wait.state else {
                    continue;
                };
                if references
                    .iter()
                    .flatten()
                    .any(|reference| reference.grant == grant)
                {
                    wait.state = Wait::Cancelled;
                    cancelled[slot] = Some(WaitId {
                        slot,
                        generation: wait.generation,
                    });
                }
            }
            Ok(cancelled)
        }

        fn retained_reference_count(&self, object: ObjectId) -> usize {
            self.waits
                .iter()
                .map(|wait| match &wait.state {
                    Wait::Pending(references) => references
                        .iter()
                        .flatten()
                        .filter(|reference| reference.object == object)
                        .count(),
                    Wait::Unused | Wait::Cancelled => 0,
                })
                .sum()
        }
    }

    #[test]
    fn two_live_aliases_of_one_object_are_refused_before_registration() {
        let mut owner = FixtureOwner::new();

        assert_eq!(
            owner.queue_wait(&[PRIMARY, ALIAS]),
            Err(Refusal::DuplicateObject)
        );
        assert_eq!(owner, FixtureOwner::new());
        assert_eq!(owner.retained_reference_count(SHARED_OBJECT), 0);

        // Each grant is usable separately. A duplicate-object rejection
        // consumes neither grant nor registration capacity.
        assert_eq!(owner.queue_wait(&[PRIMARY]).unwrap().slot, 0);
        assert_eq!(owner.queue_wait(&[ALIAS]).unwrap().slot, 1);
        assert_eq!(owner.retained_reference_count(SHARED_OBJECT), 2);
    }

    #[test]
    fn closing_unused_alias_preserves_the_wait_and_its_retained_reference() {
        let mut owner = FixtureOwner::new();
        let wait = owner.queue_wait(&[PRIMARY]).unwrap();
        let pending = owner.waits[wait.slot];

        assert_eq!(owner.revoke_grant(ALIAS), Ok([None; MAX_REGISTRATIONS]));
        assert_eq!(owner.grants, [Some(SHARED_OBJECT), None, Some(PEER_OBJECT)]);
        assert_eq!(owner.waits, [pending, WaitSlot::EMPTY]);
        assert_eq!(owner.retained_reference_count(SHARED_OBJECT), 1);
        assert_eq!(owner.queue_wait(&[ALIAS]), Err(Refusal::UnknownGrant));
        assert_eq!(owner.waits, [pending, WaitSlot::EMPTY]);
    }

    #[test]
    fn revoking_the_contributing_grant_cancels_once_without_affecting_peer() {
        let mut owner = FixtureOwner::new();
        let affected = owner.queue_wait(&[PRIMARY, PEER]).unwrap();
        let peer = owner.queue_wait(&[ALIAS]).unwrap();
        let peer_pending = owner.waits[peer.slot];
        let cancelled = WaitSlot {
            generation: affected.generation,
            state: Wait::Cancelled,
        };
        assert_eq!(owner.retained_reference_count(SHARED_OBJECT), 2);
        assert_eq!(owner.retained_reference_count(PEER_OBJECT), 1);

        assert_eq!(owner.revoke_grant(PRIMARY), Ok([Some(affected), None]));
        assert_eq!(owner.waits, [cancelled, peer_pending]);
        assert_eq!(owner.grants, [None, Some(SHARED_OBJECT), Some(PEER_OBJECT)]);
        assert_eq!(owner.retained_reference_count(SHARED_OBJECT), 1);
        assert_eq!(owner.retained_reference_count(PEER_OBJECT), 0);

        assert_eq!(owner.revoke_grant(PRIMARY), Err(Refusal::UnknownGrant));
        assert_eq!(owner.waits, [cancelled, peer_pending]);
        assert_eq!(owner.grants, [None, Some(SHARED_OBJECT), Some(PEER_OBJECT)]);
        assert_eq!(owner.retained_reference_count(SHARED_OBJECT), 1);
        assert_eq!(owner.retained_reference_count(PEER_OBJECT), 0);
    }

    #[test]
    fn closing_hosted_launch_cancels_and_retires_only_its_waits() {
        let mut closing = FixtureOwner::new();
        let mixed = closing.queue_wait(&[PRIMARY, PEER]).unwrap();
        let alias = closing.queue_wait(&[ALIAS]).unwrap();

        let mut survivor = FixtureOwner::new();
        let surviving_wait = survivor.queue_wait(&[PRIMARY, PEER]).unwrap();
        assert_eq!(surviving_wait, mixed);
        let surviving_slot = survivor.waits[surviving_wait.slot];

        // Model closing all grants in this launch's own fixture table.
        assert_eq!(closing.revoke_grant(PRIMARY), Ok([Some(mixed), None]));
        assert_eq!(closing.revoke_grant(PEER), Ok([None; MAX_REGISTRATIONS]));
        assert_eq!(closing.revoke_grant(ALIAS), Ok([None, Some(alias)]));
        assert_eq!(closing.retained_reference_count(SHARED_OBJECT), 0);
        assert_eq!(closing.retained_reference_count(PEER_OBJECT), 0);

        for wait in [mixed, alias] {
            assert_eq!(
                closing.validate_ready_reference(wait, SHARED_OBJECT),
                Err(Refusal::WaitNotPending)
            );
            assert_eq!(closing.retire_cancelled(wait), Ok(()));
            assert_eq!(
                closing.validate_ready_reference(wait, SHARED_OBJECT),
                Err(Refusal::StaleWait)
            );
        }
        assert_eq!(closing.queue_wait(&[PRIMARY]), Err(Refusal::UnknownGrant));

        assert_eq!(survivor.waits[surviving_wait.slot], surviving_slot);
        assert_eq!(
            survivor.validate_ready_reference(surviving_wait, SHARED_OBJECT),
            Ok(())
        );
        assert_eq!(survivor.retained_reference_count(SHARED_OBJECT), 1);
        assert_eq!(survivor.retained_reference_count(PEER_OBJECT), 1);
    }

    #[test]
    fn stale_object_incarnation_refuses_the_set_before_registration() {
        let mut owner = FixtureOwner::new();
        let replacement = ObjectId {
            incarnation: 2,
            ..SHARED_OBJECT
        };
        // Keep an old grant record alongside a newer occupant of its slot.
        owner.objects[replacement.slot] = replacement;
        let before = (owner.grants, owner.objects, owner.waits);

        assert_eq!(
            owner.queue_wait(&[PEER, PRIMARY]),
            Err(Refusal::StaleObject)
        );
        assert_eq!((owner.grants, owner.objects, owner.waits), before);
        assert_eq!(owner.retained_reference_count(replacement), 0);

        assert_eq!(owner.queue_wait(&[PEER]).unwrap().slot, 0);
        assert_eq!(owner.retained_reference_count(PEER_OBJECT), 1);
        assert_eq!(owner.retained_reference_count(replacement), 0);
    }

    #[test]
    fn late_cancel_and_retirement_preserve_reused_registration_capacity() {
        let mut owner = FixtureOwner::new();
        let original = owner.queue_wait(&[PRIMARY]).unwrap();
        let peer = owner.queue_wait(&[PEER]).unwrap();
        let peer_pending = owner.waits[peer.slot];

        assert_eq!(
            owner.retire_cancelled(original),
            Err(Refusal::WaitNotCancelled)
        );
        assert_eq!(owner.cancel_wait(original), Ok(()));
        assert_eq!(owner.cancel_wait(original), Err(Refusal::WaitNotPending));
        assert_eq!(
            owner.queue_wait(&[ALIAS]),
            Err(Refusal::RegistrationCapacity)
        );
        assert_eq!(owner.retire_cancelled(original), Ok(()));

        let replacement = owner.queue_wait(&[ALIAS]).unwrap();
        assert_eq!(
            replacement,
            WaitId {
                generation: original.generation + 1,
                ..original
            }
        );
        let before = (owner.grants, owner.objects, owner.waits);
        assert_eq!(owner.cancel_wait(original), Err(Refusal::StaleWait));
        assert_eq!(owner.retire_cancelled(original), Err(Refusal::StaleWait));
        assert_eq!(
            owner.queue_wait(&[PRIMARY]),
            Err(Refusal::RegistrationCapacity)
        );
        assert_eq!((owner.grants, owner.objects, owner.waits), before);
        assert_eq!(owner.retained_reference_count(SHARED_OBJECT), 1);
        assert_eq!(owner.retained_reference_count(PEER_OBJECT), 1);

        assert_eq!(owner.cancel_wait(replacement), Ok(()));
        assert_eq!(owner.retire_cancelled(original), Err(Refusal::StaleWait));
        assert_eq!(
            owner.queue_wait(&[PRIMARY]),
            Err(Refusal::RegistrationCapacity)
        );
        assert_eq!(owner.retire_cancelled(replacement), Ok(()));
        let next = owner.queue_wait(&[PRIMARY]).unwrap();
        assert_eq!(next.slot, replacement.slot);
        assert_eq!(next.generation, replacement.generation + 1);
        assert_eq!(owner.waits[peer.slot], peer_pending);
    }

    #[test]
    fn ready_notification_requires_live_wait_and_object_incarnation_after_reuse() {
        let mut owner = FixtureOwner::new();
        let original = owner.queue_wait(&[PRIMARY]).unwrap();
        let peer = owner.queue_wait(&[PEER]).unwrap();
        let peer_pending = owner.waits[peer.slot];
        assert_eq!(owner.retained_reference_count(SHARED_OBJECT), 1);

        assert_eq!(owner.revoke_grant(ALIAS), Ok([None; MAX_REGISTRATIONS]));
        assert_eq!(owner.revoke_grant(PRIMARY), Ok([Some(original), None]));
        assert_eq!(owner.retained_reference_count(SHARED_OBJECT), 0);
        assert_eq!(
            owner.validate_ready_reference(original, SHARED_OBJECT),
            Err(Refusal::WaitNotPending)
        );
        assert_eq!(owner.retire_cancelled(original), Ok(()));

        // Model slot reuse after cancellation released the retained reference.
        let replacement_object = ObjectId {
            incarnation: 2,
            ..SHARED_OBJECT
        };
        owner.objects[replacement_object.slot] = replacement_object;
        owner.grants[PRIMARY.0] = Some(replacement_object);
        let replacement = owner.queue_wait(&[PRIMARY]).unwrap();
        assert_eq!(replacement.slot, original.slot);
        assert_ne!(replacement.generation, original.generation);

        let before = (owner.grants, owner.objects, owner.waits);
        assert_eq!(
            owner.validate_ready_reference(original, SHARED_OBJECT),
            Err(Refusal::StaleWait)
        );
        assert_eq!(
            owner.validate_ready_reference(replacement, SHARED_OBJECT),
            Err(Refusal::StaleObject)
        );
        assert_eq!(
            owner.validate_ready_reference(replacement, PEER_OBJECT),
            Err(Refusal::ObjectNotRegistered)
        );
        assert_eq!(
            owner.validate_ready_reference(replacement, replacement_object),
            Ok(())
        );
        assert_eq!(owner.validate_ready_reference(peer, PEER_OBJECT), Ok(()));
        assert_eq!((owner.grants, owner.objects, owner.waits), before);
        assert_eq!(owner.waits[peer.slot], peer_pending);
    }
}
