//! Device-free consistency check for a stopped pair inventory. The selection
//! and inventory are observations. The result carries only accounting totals.
use super::{PAGE_SIZE, StoppedRegistrationIds};
use core::ops::Range;
use mrml_kernel::{
    MemoryMappingId, MemoryObjectId, MicrovmPeerPageIdentity, MicrovmPeerPageProjection,
};
use mrml_package_format::ActivatedSystemRelease;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct Backing {
    ledger: u16,
    object: MemoryObjectId,
}

#[derive(Clone, Eq, PartialEq)]
struct Slot {
    index: u32,
    gpa: Range<u64>,
}

#[derive(Clone)]
struct PrivateSlot {
    slot: Slot,
    object_page: u64,
}

#[derive(Clone)]
struct Member<'a> {
    registration: StoppedRegistrationIds,
    private: Backing,
    private_slots: &'a [PrivateSlot],
    queue: MicrovmPeerPageIdentity,
    queue_mapping: MemoryMappingId,
    queue_slot: Slot,
}

struct Selection<'a> {
    activation: ActivatedSystemRelease,
    registrations: [StoppedRegistrationIds; 2],
    private: [(Backing, u64, &'a [Range<u64>]); 2],
    queue_slots: [Slot; 2],
    queue_ledger: u16,
    queue: &'a MicrovmPeerPageProjection,
    occupied: [&'a [Slot]; 2],
}

#[derive(Debug, Eq, PartialEq)]
enum Refusal {
    Selection,
    Queue,
    PrivateExtent,
    Slot,
    DuplicateCharge,
    Overflow,
}

#[derive(Debug, Eq, PartialEq)]
struct Accounting {
    private_pages: u64,
    shared_pages: u64,
    new_slots: [usize; 2],
}

fn pages(range: &Range<u64>) -> Option<u64> {
    (range.start < range.end
        && range.start.is_multiple_of(PAGE_SIZE)
        && range.end.is_multiple_of(PAGE_SIZE))
    .then(|| (range.end - range.start) / PAGE_SIZE)
}

fn conflicts(a: &Slot, b: &Slot) -> bool {
    a.index == b.index || (a.gpa.start < b.gpa.end && b.gpa.start < a.gpa.end)
}

fn check(
    selected: &Selection<'_>,
    activation: ActivatedSystemRelease,
    members: &[Member<'_>; 2],
    shared: Backing,
) -> Result<Accounting, Refusal> {
    if activation != selected.activation
        || members.each_ref().map(|member| member.registration) != selected.registrations
    {
        return Err(Refusal::Selection);
    }
    let mappings = [
        selected.queue.first_mapping(),
        selected.queue.second_mapping(),
    ];
    if shared.ledger != selected.queue_ledger
        || shared.object != selected.queue.object()
        || mappings[0] == mappings[1]
    {
        return Err(Refusal::Queue);
    }
    let [first, second] = members.each_ref().map(|member| member.private);
    if first == second || first == shared || second == shared {
        return Err(Refusal::DuplicateCharge);
    }

    let mut private_pages = 0u64;
    let mut new_slots = [0; 2];
    for (i, member) in members.iter().enumerate() {
        if member.queue != selected.queue.identity()
            || member.queue_mapping != mappings[i]
            || pages(&member.queue_slot.gpa) != Some(1)
        {
            return Err(Refusal::Queue);
        }

        let (backing, charged_pages, ranges) = &selected.private[i];
        if member.private != *backing
            || ranges.is_empty()
            || member.private_slots.len() != ranges.len()
        {
            return Err(Refusal::PrivateExtent);
        }
        if selected.occupied[i]
            .iter()
            .any(|slot| conflicts(slot, &member.queue_slot))
        {
            return Err(Refusal::Slot);
        }

        let mut object_pages = 0u64;
        for (j, (private, range)) in member.private_slots.iter().zip(*ranges).enumerate() {
            if private.slot.gpa != *range || private.object_page != object_pages {
                return Err(Refusal::PrivateExtent);
            }
            if core::iter::once(&member.queue_slot)
                .chain(selected.occupied[i])
                .chain(member.private_slots[..j].iter().map(|p| &p.slot))
                .any(|slot| conflicts(slot, &private.slot))
            {
                return Err(Refusal::Slot);
            }
            object_pages = object_pages
                .checked_add(pages(range).ok_or(Refusal::PrivateExtent)?)
                .ok_or(Refusal::Overflow)?;
        }
        if member.queue_slot != selected.queue_slots[i] {
            return Err(Refusal::Queue);
        }
        if object_pages != *charged_pages {
            return Err(Refusal::PrivateExtent);
        }
        private_pages = private_pages
            .checked_add(object_pages)
            .ok_or(Refusal::Overflow)?;
        new_slots[i] = member
            .private_slots
            .len()
            .checked_add(1)
            .ok_or(Refusal::Overflow)?;
    }
    Ok(Accounting {
        private_pages,
        shared_pages: 1,
        new_slots,
    })
}

pub(crate) fn compare_fixture_inventory(
    activation: ActivatedSystemRelease,
    registrations: [StoppedRegistrationIds; 2],
    retired: [StoppedRegistrationIds; 2],
    private_ledger: u16,
    private_charges: [(MemoryObjectId, u64); 2],
    aliases: &[&crate::stopped_local_outcome::image_pages::queue_alias::InstalledAlias<'_>; 2],
) {
    // Synthetic slot coordinates only. The activation, registration and queue
    // identities come from the existing inert fixture owners.
    let queue = aliases[0].projection();
    let private = private_charges.map(|(object, _)| Backing {
        ledger: private_ledger,
        object,
    });
    let shared = Backing {
        ledger: crate::stopped_local_outcome::image_pages::queue_alias::FIXTURE_QUEUE_LEDGER,
        object: queue.object(),
    };
    let occupied = [Slot {
        index: 0,
        gpa: PAGE_SIZE..4 * PAGE_SIZE,
    }];
    let extents = [
        8 * PAGE_SIZE..40 * PAGE_SIZE,
        48 * PAGE_SIZE..116 * PAGE_SIZE,
    ];
    let queue_slot = Slot {
        index: 7,
        gpa: 120 * PAGE_SIZE..121 * PAGE_SIZE,
    };
    let private_slots = [
        PrivateSlot {
            slot: Slot {
                index: 5,
                gpa: extents[0].clone(),
            },
            object_page: 0,
        },
        PrivateSlot {
            slot: Slot {
                index: 6,
                gpa: extents[1].clone(),
            },
            object_page: 32,
        },
    ];
    let mut selected = Selection {
        activation,
        registrations,
        private: core::array::from_fn(|i| (private[i], private_charges[i].1, &extents[..])),
        queue_slots: [queue_slot.clone(), queue_slot.clone()],
        queue_ledger: shared.ledger,
        queue,
        occupied: [&occupied; 2],
    };
    let members = core::array::from_fn(|i| Member {
        registration: registrations[i],
        private: private[i],
        private_slots: &private_slots,
        queue: aliases[i].queue(),
        queue_mapping: aliases[i].reservation,
        // Slot numbers are VM-local. Repeating the number in two VMs is valid.
        queue_slot: queue_slot.clone(),
    });
    assert_eq!(
        check(&selected, activation, &members, shared),
        Ok(Accounting {
            private_pages: 200,
            shared_pages: 1,
            new_slots: [3, 3]
        }),
    );
    let generation = activation.generation();
    let wrong = mrml_package_format::ActivatedSystemGeneration::new(
        generation.generation(),
        *generation.generation_digest(),
        *generation.interface_catalog_digest(),
        generation.activation_sequence() + 1,
        generation.source_object(),
        generation.source_generation(),
    )
    .unwrap();
    let wrong = ActivatedSystemRelease::new(wrong, activation.release());
    assert_eq!(
        check(&selected, wrong, &members, shared),
        Err(Refusal::Selection)
    );
    for i in 0..2 {
        let mut mismatched = members.clone();
        mismatched[i].registration.1 = retired[i].1;
        assert_eq!(
            check(&selected, activation, &mismatched, shared),
            Err(Refusal::Selection)
        );
        mismatched[i].registration = registrations[i];
        mismatched[i].registration.2 = retired[i].2;
        assert_eq!(
            check(&selected, activation, &mismatched, shared),
            Err(Refusal::Selection)
        );
    }
    let mut mismatched = members.clone();
    mismatched[1].queue_mapping = mismatched[0].queue_mapping;
    assert_eq!(
        check(&selected, activation, &mismatched, shared),
        Err(Refusal::Queue)
    );
    let other = Backing {
        ledger: shared.ledger + 1,
        ..shared
    };
    assert_ne!(shared, other);
    assert_eq!(
        check(&selected, activation, &members, other),
        Err(Refusal::Queue)
    );

    let mut mismatched = members.clone();
    mismatched[1].queue_slot.index = private_slots[0].slot.index;
    assert_eq!(
        check(&selected, activation, &mismatched, shared),
        Err(Refusal::Slot)
    );
    mismatched[1].queue_slot.index = 7;
    mismatched[1].queue_slot.gpa = extents[0].start..extents[0].start + PAGE_SIZE;
    assert_eq!(
        check(&selected, activation, &mismatched, shared),
        Err(Refusal::Slot)
    );

    let mut mismatched = members.clone();
    mismatched[1].private_slots = &private_slots[..1];
    assert_eq!(
        check(&selected, activation, &mismatched, shared),
        Err(Refusal::PrivateExtent)
    );
    let mut wrong_offset = private_slots.clone();
    wrong_offset[1].object_page = 0;
    mismatched[1].private_slots = &wrong_offset;
    assert_eq!(
        check(&selected, activation, &mismatched, shared),
        Err(Refusal::PrivateExtent)
    );

    let mut mismatched = members.clone();
    mismatched[1].private = mismatched[0].private;
    assert_eq!(
        check(&selected, activation, &mismatched, shared),
        Err(Refusal::DuplicateCharge)
    );
    mismatched[1].private = shared;
    assert_eq!(
        check(&selected, activation, &mismatched, shared),
        Err(Refusal::DuplicateCharge)
    );

    selected.private[1].1 += 1;
    assert_eq!(
        check(&selected, activation, &members, shared),
        Err(Refusal::PrivateExtent)
    );
}
