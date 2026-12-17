//! Compile to metadata to check startup argument-table boundaries.

#![no_std]
#![forbid(unsafe_code)]

use mrml_doors_linux::startup::StartupArgumentTable;

const EMPTY: StartupArgumentTable = match StartupArgumentTable::in_slice(&[0; 24], 0, 0, 0) {
    Some(layout) => layout,
    None => panic!("empty argument and environment tables must fit in three words"),
};

const ONE: StartupArgumentTable = match StartupArgumentTable::in_slice(&[0; 32], 0, 1, 0) {
    Some(layout) => layout,
    None => panic!("one argument and no environment entries must fit in four words"),
};

const MULTI: StartupArgumentTable = match StartupArgumentTable::in_slice(&[0; 72], 16, 2, 2) {
    Some(layout) => layout,
    None => panic!("the seven-word prefix must fit from the aligned offset"),
};

const _: () = {
    assert!(StartupArgumentTable::ENTRY_ALIGNMENT == 16);
    assert!(StartupArgumentTable::WORD_BYTES == 8);

    assert!(EMPTY.prefix().start == 0 && EMPTY.prefix().end == 24);
    assert!(EMPTY.argv().start == 8 && EMPTY.argv().end == 8);
    assert!(EMPTY.envp().start == 16 && EMPTY.envp().end == 16);

    assert!(ONE.prefix().start == 0 && ONE.prefix().end == 32);
    assert!(ONE.argv().start == 8 && ONE.argv().end == 16);
    assert!(ONE.envp().start == 24 && ONE.envp().end == 24);

    assert!(MULTI.prefix().start == 16 && MULTI.prefix().end == 72);
    assert!(MULTI.argv().start == 24 && MULTI.argv().end == 40);
    assert!(MULTI.envp().start == 48 && MULTI.envp().end == 64);
    assert!(MULTI.prefix().end % StartupArgumentTable::ENTRY_ALIGNMENT == 8);

    assert!(StartupArgumentTable::in_slice(&[0; 71], 16, 2, 2).is_none());
    assert!(StartupArgumentTable::in_slice(&[0; 72], 8, 2, 2).is_none());
    assert!(StartupArgumentTable::in_slice(&[0; 72], 80, 0, 0).is_none());
    assert!(StartupArgumentTable::in_slice(&[0; 72], 0, usize::MAX, 0).is_none());
    assert!(StartupArgumentTable::in_slice(&[0; 72], 0, 0, usize::MAX).is_none());
};

#[cfg(test)]
#[test]
fn hosted_present_empty_entries_keep_their_slots_at_exact_capacity() {
    use mrml_doors_linux::startup::HostedStartupRequest;

    let request =
        HostedStartupRequest::new(&[b"tool", b""], &[b"Mode=", b"MODE=value"], b"/").unwrap();
    let mut arguments = request.arguments();
    assert_eq!(arguments.next(), Some(b"tool".as_slice()));
    assert_eq!(arguments.next(), Some(b"".as_slice()));
    assert_eq!(arguments.next(), None);

    // The caller compares raw names and uses the first separator.
    let value = |name: &[u8]| {
        request.environment().find_map(|entry| {
            let separator = entry.iter().position(|&byte| byte == b'=')?;
            (&entry[..separator] == name).then_some(&entry[separator + 1..])
        })
    };
    assert_eq!(value(b"Mode"), Some(b"".as_slice()));
    assert_eq!(value(b"MODE"), Some(b"value".as_slice()));
    assert_eq!(value(b"mode"), None);

    let window = [0x5a; 56];
    assert_eq!(request.argument_table(&window[..55], 0), None);
    let exact = request.argument_table(&window, 0).unwrap();
    assert_eq!(exact.argv(), 8..24);
    assert_eq!(exact.envp(), 32..48);
    assert_eq!(exact.prefix(), 0..56);
    assert_eq!(window, [0x5a; 56]);
}

#[cfg(test)]
#[test]
fn hosted_tokens_keep_literal_spaces_and_quotes() {
    use mrml_doors_linux::startup::HostedStartupRequest;

    let mut token = *br#"note "two words""#;
    let request = HostedStartupRequest::new(&[b"tool", &token, b"tail"], &[], b"/").unwrap();
    token.fill(b'?');

    let mut arguments = request.arguments();
    assert_eq!(arguments.next(), Some(b"tool".as_slice()));
    assert_eq!(arguments.next(), Some(br#"note "two words""#.as_slice()));
    assert_eq!(arguments.next(), Some(b"tail".as_slice()));
    assert_eq!(arguments.next(), None);
}
