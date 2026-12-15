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

#[test]
fn independent_listings_resume_after_a_provider_is_not_ready() {
    #[derive(Debug, Eq, PartialEq)]
    struct ProviderNotReady;

    let admitted_rows = ["alpha", "beta"];
    let mut first = DirectoryListing::default();
    let mut second = DirectoryListing::default();
    let mut calls = 0;
    let mut pause_next_continuation = true;
    let mut provider = |cursor: Option<&usize>, output: &mut [&str]| {
        calls += 1;
        if cursor.is_some() && core::mem::take(&mut pause_next_continuation) {
            return Err(ProviderNotReady);
        }
        let index = cursor.copied().unwrap_or(0);
        output[0] = admitted_rows[index];
        let next = index + 1;
        Ok((1, (next < admitted_rows.len()).then_some(next)))
    };

    let mut rows = ["unused"];
    assert_eq!(first.read_page(&mut rows, &mut provider), Ok(1));
    assert_eq!(rows, ["alpha"]);

    rows[0] = "unused";
    assert_eq!(first.read_page(&mut rows, &mut provider), Err(ProviderNotReady));
    assert_eq!(rows, ["unused"]);

    assert_eq!(second.read_page(&mut rows, &mut provider), Ok(1));
    assert_eq!(rows, ["alpha"]);
    assert_eq!(first.read_page(&mut rows, &mut provider), Ok(1));
    assert_eq!(rows, ["beta"]);
    assert_eq!(second.read_page(&mut rows, &mut provider), Ok(1));
    assert_eq!(rows, ["beta"]);
    assert_eq!(calls, 5);
}
