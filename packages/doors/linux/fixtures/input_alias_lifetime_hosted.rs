//! Hosted lifetime control for independently borrowed input aliases.

#![forbid(unsafe_code)]

use mrml_doors_linux::input::{FiniteInput, InputPosition, OpenInputDescription};

#[test]
fn ending_one_alias_preserves_the_live_cursors() {
    let bytes = b"abc";
    let independent = OpenInputDescription::new(FiniteInput::new_seekable(bytes));
    let separate = independent.alias();
    let mut byte = [b'.'; 1];
    assert_eq!(separate.read_into(&mut byte).get(), 1);
    assert_eq!(&byte, b"a");

    {
        let description = OpenInputDescription::new(FiniteInput::new_seekable(bytes));
        let survivor = description.alias();
        {
            let departing = description.alias();
            assert_eq!(departing.read_into(&mut byte).get(), 1);
            assert_eq!(&byte, b"a");
        }

        assert_eq!(survivor.position(), InputPosition::Seekable { offset: 1 });
        assert_eq!(survivor.read_into(&mut byte).get(), 1);
        assert_eq!(&byte, b"b");
        assert_eq!(survivor.position(), InputPosition::Seekable { offset: 2 });
    }

    assert_eq!(separate.position(), InputPosition::Seekable { offset: 1 });
    assert_eq!(separate.read_into(&mut byte).get(), 1);
    assert_eq!(&byte, b"b");
}
