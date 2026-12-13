use std::fmt::{Display, Write};

// Match refs.txt at the offline consumer's byte boundary.
pub(super) fn assert_matches<'a, Id: Display>(
    entries: impl IntoIterator<Item = (&'a str, Id)>,
    transcript: &[u8],
) {
    let mut observed = String::new();
    for (name, id) in entries {
        writeln!(&mut observed, "{name} {id}").unwrap();
    }
    assert_eq!(observed.as_bytes(), transcript);
}