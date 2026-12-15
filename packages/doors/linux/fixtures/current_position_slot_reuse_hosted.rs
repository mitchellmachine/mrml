//! Hosted current-position reporting across a closed and reused slot.

#![forbid(unsafe_code)]

use std::rc::Rc;

use mrml_doors_linux::input::{FiniteInput, InputPosition, OpenInputDescription, SeekFrom};

fn assert_current_position(description: &OpenInputDescription<'_>, expected: i64) {
    let alias = description.alias();
    let snapshot = InputPosition::Seekable { offset: expected };
    assert_eq!(alias.position(), snapshot);
    assert_eq!(alias.seek(SeekFrom::Current(0)), Ok(expected));
    assert_eq!(alias.position(), snapshot);
}

#[test]
fn current_position_follows_description_after_slot_reuse() {
    let bytes = *b"abcde";
    let input = FiniteInput::new_seekable(&bytes);
    let mut slots = [Some(Rc::new(OpenInputDescription::new(input))), None];
    let mut prefix = [0; 2];
    let original = slots[0].as_ref().unwrap();
    assert_eq!(original.alias().read_into(&mut prefix).get(), 2);
    assert_eq!(&prefix, b"ab");
    slots[1] = Some(Rc::clone(original));
    assert_current_position(slots[1].as_ref().unwrap(), 2);
    let earlier = slots[1].as_ref().unwrap().alias().position();

    drop(slots[0].take());
    assert!(slots[0].is_none());
    assert_current_position(slots[1].as_ref().unwrap(), 2);

    let input = FiniteInput::new_seekable(&bytes);
    slots[0] = Some(Rc::new(OpenInputDescription::new(input)));
    let independent = slots[0].as_ref().unwrap();
    let survivor = slots[1].as_ref().unwrap();
    assert_current_position(independent, 0);
    assert_current_position(survivor, 2);

    let mut byte = [0];
    assert_eq!(independent.alias().read_into(&mut byte).get(), 1);
    assert_eq!(&byte, b"a");
    assert_current_position(independent, 1);
    assert_current_position(survivor, 2);
    assert_eq!(survivor.alias().read_into(&mut byte).get(), 1);
    assert_eq!(&byte, b"c");
    assert_current_position(survivor, 3);
    assert_current_position(independent, 1);
    assert_eq!(earlier, InputPosition::Seekable { offset: 2 });
}
