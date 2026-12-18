//! Private, inert WHPX cleanup ledger. These are fixture records of the
//! processor count, exact installed GPA subranges and allocation custody.
//! No native handle, allocation address or runtime authority is represented.
extern crate std;

use std::vec::Vec;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct GpaRange {
    base: u64,
    bytes: u64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum WhpStep {
    DeleteVp(u32),
    Unmap(GpaRange),
    DeletePartition,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Step {
    Whp(WhpStep),
    FreeAllocation(u8),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Failure {
    BorrowedAllocation(u8),
    Hresult(WhpStep, i32),
    UndocumentedStatus(WhpStep, i32),
    Win32(u8, Option<u32>),
    Unobserved(Step),
}

#[derive(Clone, Copy)]
struct FreeStatus {
    value: i32,
    last_error: Option<u32>,
}

trait Operations {
    fn whp(&mut self, step: WhpStep) -> Option<i32>;
    fn free(&mut self, allocation: u8) -> Option<FreeStatus>;
}

fn check_whp(step: WhpStep, operations: &mut impl Operations) -> Result<(), Failure> {
    match operations.whp(step) {
        Some(0) => Ok(()),
        Some(code) if code < 0 => Err(Failure::Hresult(step, code)),
        Some(code) => Err(Failure::UndocumentedStatus(step, code)),
        None => Err(Failure::Unobserved(Step::Whp(step))),
    }
}

fn check_free(allocation: u8, operations: &mut impl Operations) -> Result<(), Failure> {
    match operations.free(allocation) {
        Some(status) if status.value != 0 => Ok(()),
        Some(status) => Err(Failure::Win32(allocation, status.last_error)),
        None => Err(Failure::Unobserved(Step::FreeAllocation(allocation))),
    }
}

#[derive(Debug)]
struct Mapping {
    allocation: u8,
    owned: bool,
    subranges: [Option<GpaRange>; 2],
}

#[derive(Debug)]
struct Ledger {
    vp_count: u32,
    partition_pending: bool,
    mappings: [Option<Mapping>; 2],
}

#[derive(Debug)]
struct StoppedFixture(Ledger);

#[derive(Debug)]
#[must_use = "incomplete cleanup retains the original stopped owner"]
struct Halted {
    failure: Failure,
    // Keep the exact stopped owner, not a copied inventory. An incomplete
    // native result would need a separate reviewed recovery path; this fixture
    // exposes no retry or successful-release conversion from pending custody.
    pending: StoppedFixture,
}

impl StoppedFixture {
    fn release(mut self, operations: &mut impl Operations) -> Result<(), Halted> {
        self.try_release(operations).map_err(|failure| Halted {
            failure,
            pending: self,
        })
    }

    fn try_release(&mut self, operations: &mut impl Operations) -> Result<(), Failure> {
        let ledger = &mut self.0;
        for mapping in ledger.mappings.iter().flatten() {
            if !mapping.owned {
                return Err(Failure::BorrowedAllocation(mapping.allocation));
            }
        }
        while ledger.vp_count != 0 {
            let index = ledger.vp_count - 1;
            check_whp(WhpStep::DeleteVp(index), operations)?;
            ledger.vp_count = index;
        }
        for mapping in ledger.mappings.iter_mut().flatten() {
            for installed in &mut mapping.subranges {
                if let Some(range) = *installed {
                    check_whp(WhpStep::Unmap(range), operations)?;
                    *installed = None;
                }
            }
        }
        check_whp(WhpStep::DeletePartition, operations)?;
        ledger.partition_pending = false;
        for mapping in &mut ledger.mappings {
            if let Some(backing) = mapping.as_ref() {
                check_free(backing.allocation, operations)?;
                *mapping = None;
            }
        }
        Ok(())
    }
}

struct Recorder {
    calls: Vec<Step>,
    whp_fault: Option<(WhpStep, Option<i32>)>,
    free_fault: Option<(u8, Option<FreeStatus>)>,
}

impl Recorder {
    fn new() -> Self {
        Self {
            calls: Vec::new(),
            whp_fault: None,
            free_fault: None,
        }
    }
}

impl Operations for Recorder {
    fn whp(&mut self, step: WhpStep) -> Option<i32> {
        self.calls.push(Step::Whp(step));
        match self.whp_fault {
            Some((fault_at, status)) if fault_at == step => status,
            _ => Some(0),
        }
    }

    fn free(&mut self, allocation: u8) -> Option<FreeStatus> {
        self.calls.push(Step::FreeAllocation(allocation));
        match self.free_fault {
            Some((fault_at, status)) if fault_at == allocation => status,
            _ => Some(FreeStatus {
                value: 1,
                last_error: None,
            }),
        }
    }
}

const FIRST: GpaRange = GpaRange {
    base: 0x1000,
    bytes: 0x1000,
};
const SECOND: GpaRange = GpaRange {
    base: 0x3000,
    bytes: 0x1000,
};
const THIRD: GpaRange = GpaRange {
    base: 0x7000,
    bytes: 0x2000,
};

fn fixture(second_owned: bool) -> StoppedFixture {
    StoppedFixture(Ledger {
        vp_count: 2,
        partition_pending: true,
        mappings: [
            Some(Mapping {
                allocation: 1,
                owned: true,
                subranges: [Some(FIRST), Some(SECOND)],
            }),
            Some(Mapping {
                allocation: 2,
                owned: second_owned,
                subranges: [None, Some(THIRD)],
            }),
        ],
    })
}

#[test]
fn exact_vps_and_subranges_precede_partition_and_owned_backing() {
    let mut operations = Recorder::new();
    fixture(true).release(&mut operations).unwrap();
    assert_eq!(
        operations.calls,
        [
            Step::Whp(WhpStep::DeleteVp(1)),
            Step::Whp(WhpStep::DeleteVp(0)),
            Step::Whp(WhpStep::Unmap(FIRST)),
            Step::Whp(WhpStep::Unmap(SECOND)),
            Step::Whp(WhpStep::Unmap(THIRD)),
            Step::Whp(WhpStep::DeletePartition),
            Step::FreeAllocation(1),
            Step::FreeAllocation(2),
        ]
    );
}

#[test]
fn vp_failure_retains_exact_remaining_count_and_raw_hresult() {
    let mut operations = Recorder::new();
    let step = WhpStep::DeleteVp(0);
    let code = -2_147_467_259;
    operations.whp_fault = Some((step, Some(code)));
    let incomplete = fixture(true).release(&mut operations).unwrap_err();
    assert_eq!(incomplete.failure, Failure::Hresult(step, code));
    assert_eq!(incomplete.pending.0.vp_count, 1);
    assert!(incomplete.pending.0.partition_pending);
    assert_eq!(
        operations.calls,
        [Step::Whp(WhpStep::DeleteVp(1)), Step::Whp(step)]
    );
}

#[test]
fn partial_unmap_preserves_only_unconfirmed_and_pending_ranges() {
    let mut operations = Recorder::new();
    let step = WhpStep::Unmap(SECOND);
    operations.whp_fault = Some((step, Some(-1)));
    let incomplete = fixture(true).release(&mut operations).unwrap_err();
    assert_eq!(incomplete.failure, Failure::Hresult(step, -1));
    assert_eq!(
        incomplete.pending.0.mappings[0].as_ref().unwrap().subranges,
        [None, Some(SECOND)]
    );
    assert_eq!(
        incomplete.pending.0.mappings[1].as_ref().unwrap().subranges,
        [None, Some(THIRD)]
    );
    assert!(incomplete.pending.0.partition_pending);
    assert_eq!(operations.calls.len(), 4);
    assert_eq!(operations.calls.last(), Some(&Step::Whp(step)));
}

#[test]
fn unconfirmed_partition_status_keeps_both_allocations() {
    let step = WhpStep::DeletePartition;
    for (status, failure) in [
        (None, Failure::Unobserved(Step::Whp(step))),
        (Some(1), Failure::UndocumentedStatus(step, 1)),
    ] {
        let mut operations = Recorder::new();
        operations.whp_fault = Some((step, status));
        let incomplete = fixture(true).release(&mut operations).unwrap_err();
        assert_eq!(incomplete.failure, failure);
        assert!(incomplete.pending.0.partition_pending);
        assert!(incomplete.pending.0.mappings.iter().all(Option::is_some));
        assert_eq!(operations.calls.len(), 6);
        assert_eq!(operations.calls.last(), Some(&Step::Whp(step)));
    }
}

#[test]
fn backing_error_preserves_last_error_and_only_pending_allocation() {
    let mut operations = Recorder::new();
    operations.free_fault = Some((
        2,
        Some(FreeStatus {
            value: 0,
            last_error: Some(487),
        }),
    ));
    let incomplete = fixture(true).release(&mut operations).unwrap_err();
    assert_eq!(incomplete.failure, Failure::Win32(2, Some(487)));
    assert!(!incomplete.pending.0.partition_pending);
    assert!(incomplete.pending.0.mappings[0].is_none());
    assert_eq!(
        incomplete.pending.0.mappings[1]
            .as_ref()
            .unwrap()
            .allocation,
        2
    );
    assert_eq!(operations.calls.last(), Some(&Step::FreeAllocation(2)));
}

#[test]
fn borrowed_backing_refuses_before_the_first_operation() {
    let mut operations = Recorder::new();
    let incomplete = fixture(false).release(&mut operations).unwrap_err();
    assert_eq!(incomplete.failure, Failure::BorrowedAllocation(2));
    assert_eq!(incomplete.pending.0.vp_count, 2);
    assert!(operations.calls.is_empty());
}

#[test]
fn incomplete_release_keeps_its_owner_after_an_independent_success() {
    let mut original_operations = Recorder::new();
    original_operations.whp_fault = Some((WhpStep::Unmap(SECOND), Some(-1)));
    let incomplete = fixture(true).release(&mut original_operations).unwrap_err();
    assert_eq!(
        incomplete.failure,
        Failure::Hresult(WhpStep::Unmap(SECOND), -1)
    );

    let mut other_operations = Recorder::new();
    fixture(true).release(&mut other_operations).unwrap();
    assert_eq!(
        other_operations.calls.last(),
        Some(&Step::FreeAllocation(2))
    );
    assert_eq!(incomplete.pending.0.vp_count, 0);
    assert_eq!(
        incomplete.pending.0.mappings[0].as_ref().unwrap().subranges,
        [None, Some(SECOND)]
    );
    assert!(incomplete.pending.0.partition_pending);
}
