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
        fn key(row: &(&'static str, u32)) -> &[u8] {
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
}
