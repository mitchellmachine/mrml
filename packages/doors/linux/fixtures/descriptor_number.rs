//! Compile to metadata to check the descriptor-number value contract.

#![no_std]
#![forbid(unsafe_code)]

use core::mem::{align_of, size_of};
use mrml_doors_linux::descriptor::DescriptorNumber;

const _: () = {
    assert!(size_of::<DescriptorNumber>() == 4);
    assert!(align_of::<DescriptorNumber>() == 4);
    assert!(DescriptorNumber::STDOUT.get() == 1);

    assert_round_trip(0);
    assert_round_trip(DescriptorNumber::STDOUT.get());
    assert_round_trip(7);
    assert_round_trip(i32::MAX);
};

const fn assert_round_trip(number: i32) {
    let Some(descriptor) = DescriptorNumber::new(number) else {
        panic!("expected a representable descriptor number");
    };
    assert!(descriptor.get() == number);
}
