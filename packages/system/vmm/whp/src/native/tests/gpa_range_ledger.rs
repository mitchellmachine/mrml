//! Inert, private ledger for the GPA subranges of one owned allocation.
//! Uses WHPX's actual range descriptors and table bound. Backing here is
//! an inert fixture value, and observations confer no native authority.

use super::super::MAX_SUBMAPPINGS;
use crate::{GuestRange, MapPermissions, WhpError};
use core::ops::Range;
use mrml_kernel::PAGE_SIZE;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Change {
    Install(GuestRange),
    Remove(GuestRange),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct Unconfirmed {
    change: Change,
    hresult: Option<i32>,
}

#[derive(Debug, Eq, PartialEq)]
enum Refusal {
    Unconfirmed(Unconfirmed),
    OutsideBacking,
    Overlap,
    TableFull,
    NotInstalled,
}

// Inert stand-in for private backing retained by the native owner.
#[derive(Debug)]
struct OwnedBacking(GuestRange);

#[derive(Debug)]
struct Ledger {
    backing: OwnedBacking,
    acknowledged: [Option<GuestRange>; MAX_SUBMAPPINGS],
    unconfirmed: Option<Unconfirmed>,
}

#[derive(Debug)]
#[must_use]
struct Pending<'a> {
    ledger: &'a mut Ledger,
    slot: usize,
    change: Change,
}

fn interval(range: GuestRange) -> Range<u64> {
    // GuestRange::new has already checked the exclusive end.
    range.guest_address()..range.guest_address() + range.size()
}

impl Ledger {
    fn new(backing: OwnedBacking) -> Self {
        Self {
            backing,
            acknowledged: [None; MAX_SUBMAPPINGS],
            unconfirmed: None,
        }
    }

    fn installed(&self) -> Result<&[Option<GuestRange>], Refusal> {
        match self.unconfirmed {
            Some(detail) => Err(Refusal::Unconfirmed(detail)),
            None => Ok(&self.acknowledged),
        }
    }

    fn begin(&mut self, change: Change) -> Result<Pending<'_>, Refusal> {
        let installed = self.installed()?;
        let range = match change {
            Change::Install(range) | Change::Remove(range) => range,
        };
        let span = interval(range);
        let allocation = interval(self.backing.0);
        if span.start < allocation.start || span.end > allocation.end {
            return Err(Refusal::OutsideBacking);
        }
        let slot = match change {
            Change::Install(_) => {
                if installed.iter().flatten().any(|other| {
                    let other = interval(*other);
                    span.start < other.end && other.start < span.end
                }) {
                    return Err(Refusal::Overlap);
                }
                installed
                    .iter()
                    .position(Option::is_none)
                    .ok_or(Refusal::TableFull)?
            }
            Change::Remove(_) => installed
                .iter()
                .position(|entry| *entry == Some(range))
                .ok_or(Refusal::NotInstalled)?,
        };
        // Establish the unresolved operation before handing off observation.
        // An abandoned observation leaves terminal unknown state.
        self.unconfirmed = Some(Unconfirmed {
            change,
            hresult: None,
        });
        Ok(Pending {
            ledger: self,
            slot,
            change,
        })
    }
}

impl Pending<'_> {
    fn observe(self, hresult: Option<i32>) -> Result<(), Refusal> {
        if hresult != Some(0) {
            let detail = Unconfirmed {
                change: self.change,
                hresult,
            };
            self.ledger.unconfirmed = Some(detail);
            return Err(Refusal::Unconfirmed(detail));
        }
        self.ledger.acknowledged[self.slot] = match self.change {
            Change::Install(range) => Some(range),
            Change::Remove(_) => None,
        };
        self.ledger.unconfirmed = None;
        Ok(())
    }
}

fn range(base: u64, size: u64, permissions: MapPermissions) -> GuestRange {
    GuestRange::new(base, size, permissions).unwrap()
}

#[test]
fn acknowledges_full_removal_and_each_exact_split_range() {
    let whole = range(PAGE_SIZE, 2 * PAGE_SIZE, MapPermissions::read_write());
    let first = range(PAGE_SIZE, PAGE_SIZE, MapPermissions::read_only());
    let second = range(2 * PAGE_SIZE, PAGE_SIZE, MapPermissions::read_execute());
    let mut ledger = Ledger::new(OwnedBacking(whole));
    for change in [
        Change::Install(whole),
        Change::Remove(whole),
        Change::Install(first),
        Change::Install(second),
    ] {
        ledger.begin(change).unwrap().observe(Some(0)).unwrap();
    }
    let installed = ledger.installed().unwrap();
    assert_eq!(installed[..2], [Some(first), Some(second)]);
    assert!(installed[2..].iter().all(Option::is_none));
    assert_eq!(ledger.backing.0, whole);
}

#[test]
fn failed_second_observation_preserves_only_the_acknowledged_prefix_and_backing() {
    let whole = range(PAGE_SIZE, 2 * PAGE_SIZE, MapPermissions::read_write());
    let first = range(PAGE_SIZE, PAGE_SIZE, MapPermissions::read_only());
    let second = range(2 * PAGE_SIZE, PAGE_SIZE, MapPermissions::read_only());
    let mut ledger = Ledger::new(OwnedBacking(whole));
    ledger
        .begin(Change::Install(first))
        .unwrap()
        .observe(Some(0))
        .unwrap();
    let change = Change::Install(second);
    let hresult = Some(-1);
    let detail = Unconfirmed { change, hresult };
    assert_eq!(
        ledger.begin(change).unwrap().observe(hresult),
        Err(Refusal::Unconfirmed(detail))
    );
    assert_eq!(ledger.installed(), Err(Refusal::Unconfirmed(detail)));
    assert_eq!(
        ledger.begin(Change::Remove(first)).unwrap_err(),
        Refusal::Unconfirmed(detail)
    );
    assert_eq!(ledger.acknowledged[..2], [Some(first), None]);
    assert_eq!(ledger.backing.0, whole);
}

#[test]
fn missing_observation_keeps_the_removed_range_unconfirmed() {
    let whole = range(PAGE_SIZE, PAGE_SIZE, MapPermissions::read_write());
    let mut ledger = Ledger::new(OwnedBacking(whole));
    ledger
        .begin(Change::Install(whole))
        .unwrap()
        .observe(Some(0))
        .unwrap();
    let change = Change::Remove(whole);
    {
        let _pending = ledger.begin(change).unwrap();
    }
    assert_eq!(
        ledger.installed(),
        Err(Refusal::Unconfirmed(Unconfirmed {
            change,
            hresult: None
        }))
    );
    assert_eq!(ledger.acknowledged[0], Some(whole));
    assert_eq!(ledger.backing.0, whole);
}

#[test]
fn rejects_overflow_overlap_outside_ranges_and_full_table_before_observation() {
    let permission = MapPermissions::read_only();
    assert_eq!(
        GuestRange::new(u64::MAX & !(PAGE_SIZE - 1), PAGE_SIZE, permission),
        Err(WhpError::MemoryOverflow),
    );
    let whole = range(
        PAGE_SIZE,
        (MAX_SUBMAPPINGS as u64 + 1) * PAGE_SIZE,
        permission,
    );
    let mut ledger = Ledger::new(OwnedBacking(whole));
    let crossing = range(interval(whole).end - PAGE_SIZE, 2 * PAGE_SIZE, permission);
    assert_eq!(
        ledger.begin(Change::Install(crossing)).unwrap_err(),
        Refusal::OutsideBacking
    );
    assert_eq!(
        ledger.begin(Change::Remove(whole)).unwrap_err(),
        Refusal::NotInstalled
    );
    for slot in 0..MAX_SUBMAPPINGS {
        let part = range((slot as u64 + 1) * PAGE_SIZE, PAGE_SIZE, permission);
        ledger
            .begin(Change::Install(part))
            .unwrap()
            .observe(Some(0))
            .unwrap();
    }
    let overlap = range(PAGE_SIZE, PAGE_SIZE, MapPermissions::read_write());
    assert_eq!(
        ledger.begin(Change::Install(overlap)).unwrap_err(),
        Refusal::Overlap
    );
    let tail = range(interval(whole).end - PAGE_SIZE, PAGE_SIZE, permission);
    assert_eq!(
        ledger.begin(Change::Install(tail)).unwrap_err(),
        Refusal::TableFull
    );
    assert!(ledger.installed().unwrap().iter().all(Option::is_some));
}
