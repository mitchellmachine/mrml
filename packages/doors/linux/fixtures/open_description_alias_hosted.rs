//! Hosted input alias and independent description control.

#![forbid(unsafe_code)]

use mrml_doors_linux::input::{FiniteInput, OpenInputDescription, SeekFrom};

#[test]
fn read_and_seek_share_one_description_cursor() {
    let bytes = b"abcde";
    let mut admitted = FiniteInput::new_seekable(bytes);
    assert_eq!(admitted.seek(SeekFrom::Start(1)), Ok(1));
    let shared = OpenInputDescription::new(admitted);
    let independent = OpenInputDescription::new(FiniteInput::new_seekable(bytes));
    let separate = independent.alias();
    let mut byte = [b'.'; 1];

    {
        let first = shared.alias();
        let second = shared.alias();
        assert_eq!(first.read_into(&mut byte).get(), 1);
        assert_eq!(&byte, b"b");
        assert_eq!(second.read_into(&mut byte).get(), 1);
        assert_eq!(&byte, b"c");
        assert_eq!(second.seek(SeekFrom::Start(4)), Ok(4));
        assert_eq!(first.read_into(&mut byte).get(), 1);
        assert_eq!(&byte, b"e");
        assert_eq!(separate.read_into(&mut byte).get(), 1);
        assert_eq!(&byte, b"a");
    }

    assert_eq!(shared.alias().read_into(&mut byte).get(), 0);
    assert_eq!(separate.read_into(&mut byte).get(), 1);
    assert_eq!(&byte, b"b");
}
