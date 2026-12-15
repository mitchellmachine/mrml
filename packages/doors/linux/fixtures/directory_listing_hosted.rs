//! Hosted control for exhausting a two-page caller-owned listing.

#![forbid(unsafe_code)]

use core::convert::Infallible;
use mrml_doors_linux::directory::DirectoryListing;

#[test]
fn final_directory_page_stays_exhausted_without_another_provider_call() {
    let admitted_rows = ["alpha", "beta"];
    let mut listing = DirectoryListing::default();
    let mut calls = 0;
    let mut provider = |cursor: Option<&usize>, output: &mut [&str]| {
        let index = cursor.copied().unwrap_or(0);
        assert_eq!(cursor, if calls == 0 { None } else { Some(&1) });
        calls += 1;
        output[0] = admitted_rows[index];
        let next = index + 1;
        Ok::<_, Infallible>((1, (next < admitted_rows.len()).then_some(next)))
    };

    let mut rows = ["unused"];
    assert_eq!(listing.read_page(&mut rows, &mut provider), Ok(1));
    assert_eq!(rows, ["alpha"]);
    assert_eq!(listing.read_page(&mut rows, &mut provider), Ok(1));
    assert_eq!(rows, ["beta"]);

    rows[0] = "unused";
    assert_eq!(listing.read_page(&mut rows, &mut provider), Ok(0));
    assert_eq!(listing.read_page(&mut rows, &mut provider), Ok(0));
    assert_eq!(rows, ["unused"]);
    assert_eq!(calls, 2);
}
