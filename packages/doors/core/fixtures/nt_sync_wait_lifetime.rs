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
    struct WaitId(usize);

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

    #[derive(Debug, Eq, PartialEq)]
    enum Refusal {
        InvalidSetSize,
        UnknownGrant,
        StaleObject,
        DuplicateObject,
        RegistrationCapacity,
    }

    #[derive(Debug, Eq, PartialEq)]
    struct FixtureOwner {
        // These three grant records are fixture data. Their recorded objects
        // are checked against the live slots under the same owner borrow.
        grants: [Option<ObjectId>; 3],
        objects: [ObjectId; 2],
        waits: [Wait; MAX_REGISTRATIONS],
    }

    impl FixtureOwner {
        fn new() -> Self {
            Self {
                grants: [Some(SHARED_OBJECT), Some(SHARED_OBJECT), Some(PEER_OBJECT)],
                objects: [SHARED_OBJECT, PEER_OBJECT],
                waits: [Wait::Unused; MAX_REGISTRATIONS],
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
            let slot = self
                .waits
                .iter()
                .position(|wait| *wait == Wait::Unused)
                .ok_or(Refusal::RegistrationCapacity)?;
            self.waits[slot] = Wait::Pending(references);
            Ok(WaitId(slot))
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
                let Wait::Pending(references) = wait else {
                    continue;
                };
                if references
                    .iter()
                    .flatten()
                    .any(|reference| reference.grant == grant)
                {
                    *wait = Wait::Cancelled;
                    cancelled[slot] = Some(WaitId(slot));
                }
            }
            Ok(cancelled)
        }

        fn retained_reference_count(&self, object: ObjectId) -> usize {
            self.waits
                .iter()
                .map(|wait| match wait {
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
        assert_eq!(owner.queue_wait(&[PRIMARY]), Ok(WaitId(0)));
        assert_eq!(owner.queue_wait(&[ALIAS]), Ok(WaitId(1)));
        assert_eq!(owner.retained_reference_count(SHARED_OBJECT), 2);
    }

    #[test]
    fn closing_unused_alias_preserves_the_wait_and_its_retained_reference() {
        let mut owner = FixtureOwner::new();
        let wait = owner.queue_wait(&[PRIMARY]).unwrap();
        let pending = owner.waits[wait.0];

        assert_eq!(owner.revoke_grant(ALIAS), Ok([None; MAX_REGISTRATIONS]));
        assert_eq!(owner.grants, [Some(SHARED_OBJECT), None, Some(PEER_OBJECT)]);
        assert_eq!(owner.waits, [pending, Wait::Unused]);
        assert_eq!(owner.retained_reference_count(SHARED_OBJECT), 1);
        assert_eq!(owner.queue_wait(&[ALIAS]), Err(Refusal::UnknownGrant));
        assert_eq!(owner.waits, [pending, Wait::Unused]);
    }

    #[test]
    fn revoking_the_contributing_grant_cancels_once_without_affecting_peer() {
        let mut owner = FixtureOwner::new();
        let affected = owner.queue_wait(&[PRIMARY, PEER]).unwrap();
        let peer = owner.queue_wait(&[ALIAS]).unwrap();
        let peer_pending = owner.waits[peer.0];
        assert_eq!(owner.retained_reference_count(SHARED_OBJECT), 2);
        assert_eq!(owner.retained_reference_count(PEER_OBJECT), 1);

        assert_eq!(owner.revoke_grant(PRIMARY), Ok([Some(affected), None]));
        assert_eq!(owner.waits, [Wait::Cancelled, peer_pending]);
        assert_eq!(owner.grants, [None, Some(SHARED_OBJECT), Some(PEER_OBJECT)]);
        assert_eq!(owner.retained_reference_count(SHARED_OBJECT), 1);
        assert_eq!(owner.retained_reference_count(PEER_OBJECT), 0);

        assert_eq!(owner.revoke_grant(PRIMARY), Err(Refusal::UnknownGrant));
        assert_eq!(owner.waits, [Wait::Cancelled, peer_pending]);
        assert_eq!(owner.grants, [None, Some(SHARED_OBJECT), Some(PEER_OBJECT)]);
        assert_eq!(owner.retained_reference_count(SHARED_OBJECT), 1);
        assert_eq!(owner.retained_reference_count(PEER_OBJECT), 0);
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

        assert_eq!(owner.queue_wait(&[PEER]), Ok(WaitId(0)));
        assert_eq!(owner.retained_reference_count(PEER_OBJECT), 1);
        assert_eq!(owner.retained_reference_count(replacement), 0);
    }
}
