#![no_std]

//! Bytewise ordering of borrowed rows from a fixed-capacity namespace.
//!
//! Callers retain the row types, identity, cursor checks, and output projection.

/// Collects the occupied prefix's rows strictly after the supplied native key.
/// The caller supplies a scratch array of the same capacity as the input.
/// Returns None without changing scratch if the occupied length exceeds that
/// capacity. The populated prefix is ordered by the exact native bytes.
pub fn collect_after<'a, Row, const N: usize>(
    entries: &'a [Option<Row>; N],
    occupied: usize,
    after: Option<&[u8]>,
    scratch: &mut [Option<&'a Row>; N],
    key: impl Fn(&Row) -> &[u8],
    mut probe: impl FnMut(),
) -> Option<usize> {
    let mut count = 0;
    for slot in entries.get(..occupied)? {
        probe();
        if let Some(row) = slot {
            if after.is_none_or(|last| key(row) > last) {
                scratch[count] = Some(row);
                count += 1;
            }
        }
    }
    scratch[..count].sort_unstable_by(|left, right| {
        let left = left.expect("populated ordering row");
        let right = right.expect("populated ordering row");
        key(left).cmp(key(right))
    });
    Some(count)
}

#[cfg(test)]
mod tests {
    use super::collect_after;

    #[test]
    fn bounded_native_order_preserves_the_adapters_row_identity() {
        let entries = [Some(("z", 3)), Some(("\u{e9}", 1)), Some(("e\u{301}", 2)), None];
        let sentinel = ("sentinel", 0);
        let mut scratch = [Some(&sentinel); 4];
        fn key<'a>(row: &'a (&'static str, u32)) -> &'a [u8] {
            row.0.as_bytes()
        }
        let mut probes = 0;
        assert_eq!(
            collect_after(&entries, 3, None, &mut scratch, key, || probes += 1),
            Some(3)
        );
        assert_eq!(probes, 3);
        assert_eq!(
            scratch,
            [entries[2].as_ref(), entries[0].as_ref(), entries[1].as_ref(), Some(&sentinel)]
        );
        assert_eq!(
            collect_after(&entries, 3, Some(b"z"), &mut scratch, key, || {}),
            Some(1)
        );
        assert_eq!(scratch[0], entries[1].as_ref());
        let prior = scratch;
        assert_eq!(collect_after(&entries, 5, None, &mut scratch, key, || {}), None);
        assert_eq!(scratch, prior);
    }

    #[test]
    fn fake_consumer_pages_native_ids_with_caller_owned_buffers() {
        #[derive(Clone, Copy, Debug, Eq, PartialEq)]
        struct NativeId(u16);

        #[derive(Clone, Copy, Debug, Eq, PartialEq)]
        struct Row {
            name: &'static str,
            id: NativeId,
        }

        #[derive(Debug, Eq, PartialEq)]
        enum ReadError {
            Capacity,
        }

        // A continuation is just a native key in this one immutable fake view.
        // Real callers remain responsible for scope and generation checks.
        fn page<'a, const N: usize>(
            rows: &'a [Option<Row>; N],
            occupied: usize,
            after: Option<&str>,
            scratch: &mut [Option<&'a Row>; N],
            output: &mut [Row],
        ) -> Result<(usize, Option<&'static str>), ReadError> {
            if output.is_empty() && occupied != 0 {
                return Err(ReadError::Capacity);
            }
            let count = collect_after(rows, occupied, after.map(str::as_bytes), scratch, |row| {
                row.name.as_bytes()
            }, || {}).ok_or(ReadError::Capacity)?;

            let written = count.min(output.len());
            let mut last = None;
            for (slot, row) in output[..written].iter_mut().zip(scratch[..written].iter().flatten()) {
                *slot = **row;
                last = Some(row.name);
            }
            Ok((written, last.filter(|_| written < count)))
        }

        let first = Row { name: "Alpha", id: NativeId(9) };
        let second = Row { name: "Beta", id: NativeId(4) };
        let third = Row { name: "Gamma", id: NativeId(2) };
        let rows = [Some(third), Some(first), Some(second), None];
        let mut scratch = [None; 4];
        let sentinel = Row { name: "unused", id: NativeId(0) };
        let mut output = [sentinel; 3];

        let (written, next) = page(&rows, 3, None, &mut scratch, &mut output[..1]).unwrap();
        assert_eq!((written, next), (1, Some("Alpha")));
        assert_eq!(output, [first, sentinel, sentinel]);

        output.fill(sentinel);
        let previous_scratch = scratch;
        assert_eq!(page(&rows, 3, next, &mut scratch, &mut output[..0]), Err(ReadError::Capacity));
        assert_eq!(output, [sentinel; 3]);
        assert_eq!(scratch, previous_scratch);

        assert_eq!(page(&rows, 3, next, &mut scratch, &mut output), Ok((2, None)));
        assert_eq!(output, [second, third, sentinel]);
    }
}
