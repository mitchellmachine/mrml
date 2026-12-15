//! Standalone development example using only fixed synthetic declarations.

use std::ffi::OsStr;
use std::process::ExitCode;

use mrml_git::ObjectFormat;
use mrml_gitd_offline_preflight::{Bound, Declared, Outcome, assess};
use mrml_gitd_offline_preflight::owner::{
    AdditionalSpace, DeclaredSelection, DirectoryIdentity, Handoff, HandoffDenial, OwnerRequest,
    PublicationBinding, SelectedStatement, Space, plan_handoff,
};

fn main() -> ExitCode {
    let mut args = std::env::args_os().skip(1);
    let handoff = match (args.next().as_deref(), args.next()) {
        (None, None) => false,
        (Some(mode), None) if mode == OsStr::new("--handoff-v1") => true,
        _ => {
            eprintln!("usage: mirror-intake-reservation-example [--handoff-v1]");
            return ExitCode::from(64);
        }
    };

    let declared = Declared {
        format: ObjectFormat::Sha256,
        pack: 80,
        decoded: 40,
        objects: 2,
        largest: 30,
        decoder: Bound::Upper(200),
        index: Bound::Unused,
        scratch_capacity: Some((42, 2)),
    };
    let binding = PublicationBinding {
        export: DirectoryIdentity { device: 0, inode: 0, uid: 0 },
        storage_owner_uid: 0,
        expected_active: None,
        generation: 1,
        statement_sha256: [0; 32],
    };
    let extra = AdditionalSpace {
        candidate_files: Space { bytes: 13, inodes: 3 },
        metadata: Space { bytes: 8, inodes: 1 },
        retained: Space { bytes: 64, inodes: 2 },
        recovery: Space { bytes: 9, inodes: 1 },
    };
    let allocation_unit = 8;
    if handoff {
        return show_handoff(&declared, binding, extra, allocation_unit);
    }

    let Outcome::Fit(logical) = assess(&declared).expect("valid synthetic declaration").outcome else {
        panic!("synthetic declaration must fit");
    };
    let request = OwnerRequest::new(binding, logical, extra).expect("valid synthetic request");
    let breakdown = request.required_breakdown(allocation_unit).expect("bounded synthetic estimate");
    println!("mirror-intake-reservation-example-v1 input=synthetic backing=unverified allocation_unit={allocation_unit}");
    println!("component bytes inodes");
    for (name, space) in [
        ("staged-pack", breakdown.staged_pack),
        ("scratch", breakdown.scratch),
        ("candidate-files", breakdown.candidate_files),
        ("alignment-headroom", breakdown.alignment_headroom),
        ("metadata", breakdown.metadata),
        ("retained", breakdown.retained),
        ("recovery", breakdown.recovery),
        ("total", breakdown.total),
    ] {
        println!("{name} {} {}", space.bytes, space.inodes);
    }
    ExitCode::SUCCESS
}

fn show_handoff(
    declared: &Declared,
    binding: PublicationBinding,
    extra: AdditionalSpace,
    allocation_unit: u64,
) -> ExitCode {
    let empty = DeclaredSelection { export: binding.export, active: None };
    let selected = DeclaredSelection {
        export: binding.export,
        active: Some(SelectedStatement {
            generation: binding.generation,
            statement_sha256: binding.statement_sha256,
        }),
    };
    let unchanged = PublicationBinding { expected_active: Some(binding.generation), ..binding };
    let cases = [
        plan_handoff(declared, binding, Some(empty), extra, allocation_unit),
        plan_handoff(declared, binding, None, extra, allocation_unit),
        plan_handoff(declared, unchanged, Some(selected), extra, allocation_unit),
    ];
    let [
        Ok(Handoff::Prepared { required, .. }),
        Err(HandoffDenial::SelectionUnavailable),
        Ok(Handoff::Unchanged),
    ] = cases else {
        eprintln!("synthetic handoff did not produce the expected outcomes");
        return ExitCode::FAILURE;
    };

    let prefix = "mirror-intake-handoff-example-v1 input=synthetic backing=unverified";
    println!(
        "{prefix} case=declared-empty result=prepared request=logical bytes={} inodes={}",
        required.bytes, required.inodes,
    );
    println!("{prefix} case=no-observation result=denied reason=selection-unavailable request=none");
    println!("{prefix} case=same-statement result=unchanged request=none");
    ExitCode::SUCCESS
}
