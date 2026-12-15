//! Hosted ownership control for read-only descriptor slots.

#![forbid(unsafe_code)]

use std::rc::Rc;

use mrml_doors_linux::descriptor::DescriptorNumber;
use mrml_doors_linux::input::{FiniteInput, OpenInputDescription};

type DescriptorSlots<'a> = [Option<Rc<OpenInputDescription<'a>>>; 3];

fn slot_index(number: DescriptorNumber) -> usize {
    usize::try_from(number.get()).expect("nonnegative fixture slot index")
}

#[test]
fn closing_slots_retires_descriptions_after_last_use() {
    let backing = *b"abc";
    let shared = Rc::new(OpenInputDescription::new(FiniteInput::new(&backing)));
    let independent = Rc::new(OpenInputDescription::new(FiniteInput::new(&backing)));
    let shared_lifetime = Rc::downgrade(&shared);
    let independent_lifetime = Rc::downgrade(&independent);
    let first_handle = Rc::clone(&shared);
    let mut slots: DescriptorSlots<'_> = [Some(first_handle), Some(shared), Some(independent)];
    let first = slot_index(DescriptorNumber::new(0).unwrap());
    let sibling = slot_index(DescriptorNumber::new(1).unwrap());
    let separate = slot_index(DescriptorNumber::new(2).unwrap());
    let mut byte = [0];

    let first_use = slots[first].as_ref().unwrap().alias();
    assert_eq!(first_use.read_into(&mut byte).get(), 1);
    assert_eq!(&byte, b"a");
    drop(slots[first].take().unwrap());
    assert!(slots[first].is_none());

    let in_flight = Rc::clone(slots[sibling].as_ref().unwrap());
    drop(slots[sibling].take().unwrap());
    assert!(slots[sibling].is_none());
    assert!(shared_lifetime.upgrade().is_some());
    assert_eq!(in_flight.alias().read_into(&mut byte).get(), 1);
    assert_eq!(&byte, b"b");
    drop(in_flight);
    assert!(shared_lifetime.upgrade().is_none());

    let independent_use = slots[separate].as_ref().unwrap().alias();
    assert_eq!(independent_use.read_into(&mut byte).get(), 1);
    assert_eq!(&byte, b"a");
    drop(slots);
    assert!(independent_lifetime.upgrade().is_none());
    assert_eq!(&backing, b"abc");
}
