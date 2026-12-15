//! Hosted regular-file size observation over caller-owned bytes.

#![forbid(unsafe_code)]

use mrml_doors_linux::input::{FiniteInput, InputPosition, OpenInputDescription, SeekFrom};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct RegularFileMetadata {
    size_bytes: i64,
}

struct HostedRegularFile<'a> {
    description: OpenInputDescription<'a>,
    metadata: RegularFileMetadata,
}

impl<'a> HostedRegularFile<'a> {
    fn new(backing: &'a [u8]) -> Self {
        Self {
            description: OpenInputDescription::new(FiniteInput::new_seekable(backing)),
            metadata: RegularFileMetadata {
                size_bytes: i64::try_from(backing.len()).expect("x86-64 slice length fits off_t"),
            },
        }
    }

    fn metadata(&self) -> RegularFileMetadata {
        self.metadata
    }
}

#[test]
fn regular_file_length_is_independent_of_the_shared_cursor() {
    let backing = *b"abcde";
    let file = HostedRegularFile::new(&backing);
    let reader = file.description.alias();
    let observer = file.description.alias();
    let metadata = file.metadata();
    assert_eq!(metadata.size_bytes, 5);

    let mut prefix = [0; 2];
    assert_eq!(reader.read_into(&mut prefix).get(), 2);
    assert_eq!(&prefix, b"ab");
    let copied_position = observer.position();
    assert_eq!(copied_position, InputPosition::Seekable { offset: 2 });
    assert_eq!(file.metadata(), metadata);
    assert_eq!(observer.position(), copied_position);

    assert_eq!(reader.seek(SeekFrom::Start(8)), Ok(8));
    assert_eq!(file.metadata().size_bytes, 5);
    assert_eq!(observer.position(), InputPosition::Seekable { offset: 8 });
    assert_eq!(copied_position, InputPosition::Seekable { offset: 2 });
    assert_eq!(&backing, b"abcde");
}
