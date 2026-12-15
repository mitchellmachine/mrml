//! Hosted queries of already-admitted input positions.

#![forbid(unsafe_code)]

use mrml_doors_linux::input::{FiniteInput, InputPosition, OpenInputDescription, SeekFrom};

#[test]
fn position_observes_only_the_borrowed_description() {
    let bytes = b"abcde";
    let shared = OpenInputDescription::new(FiniteInput::new_seekable(bytes));
    let independent = OpenInputDescription::new(FiniteInput::new_seekable(bytes));
    let sequential = OpenInputDescription::new(FiniteInput::new(bytes));
    let first = shared.alias();
    let second = shared.alias();
    let other = independent.alias();
    let sequential = sequential.alias();

    let mut prefix = [b'.'; 2];
    assert_eq!(first.read_into(&mut prefix).get(), 2);
    assert_eq!(&prefix, b"ab");
    assert_eq!(second.position(), InputPosition::Seekable { offset: 2 });
    assert_eq!(first.position(), InputPosition::Seekable { offset: 2 });
    assert_eq!(other.position(), InputPosition::Seekable { offset: 0 });

    assert_eq!(second.seek(SeekFrom::Start(3)), Ok(3));
    assert_eq!(first.position(), InputPosition::Seekable { offset: 3 });
    let mut byte = [b'.'; 1];
    assert_eq!(first.read_into(&mut byte).get(), 1);
    assert_eq!(&byte, b"d");
    assert_eq!(second.position(), InputPosition::Seekable { offset: 4 });
    assert_eq!(other.position(), InputPosition::Seekable { offset: 0 });

    assert_eq!(second.read_into(&mut byte).get(), 1);
    assert_eq!(&byte, b"e");
    let end = InputPosition::Seekable { offset: 5 };
    assert_eq!(first.position(), end);
    byte = [b'.'; 1];
    assert_eq!(first.read_into(&mut byte).get(), 0);
    assert_eq!(&byte, b".");
    assert_eq!(first.position(), end);
    assert_eq!(second.position(), end);

    assert_eq!(other.position(), InputPosition::Seekable { offset: 0 });
    assert_eq!(other.read_into(&mut byte).get(), 1);
    assert_eq!(&byte, b"a");
    assert_eq!(other.position(), InputPosition::Seekable { offset: 1 });
    assert_eq!(first.position(), end);

    assert_eq!(sequential.position(), InputPosition::SequentialOnly);
    assert_eq!(sequential.read_into(&mut byte).get(), 1);
    assert_eq!(&byte, b"a");
    assert_eq!(sequential.position(), InputPosition::SequentialOnly);
}
