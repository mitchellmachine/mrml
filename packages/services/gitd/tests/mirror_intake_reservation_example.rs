//! Standalone development example using only fixed synthetic declarations.

use std::process::ExitCode;

use mrml_git::ObjectFormat;
use mrml_gitd_offline_preflight::{Bound, Declared, Outcome, assess};
use mrml_gitd_offline_preflight::owner::{
    AdditionalSpace, DirectoryIdentity, OwnerRequest, PublicationBinding, Space,
};

fn main() -> ExitCode {
    if std::env::args_os().len() != 1 {
        eprintln!("usage: mirror-intake-reservation-example (takes no arguments)");
        return ExitCode::from(64);
    }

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
    let Outcome::Fit(logical) = assess(&declared).expect("valid synthetic declaration").outcome else {
        panic!("synthetic declaration must fit");
    };

    let request = OwnerRequest::new(
        PublicationBinding {
            export: DirectoryIdentity { device: 0, inode: 0, uid: 0 },
            storage_owner_uid: 0,
            expected_active: None,
            generation: 1,
            statement_sha256: [0; 32],
        },
        logical,
        AdditionalSpace {
            candidate_files: Space { bytes: 13, inodes: 3 },
            metadata: Space { bytes: 8, inodes: 1 },
            retained: Space { bytes: 64, inodes: 2 },
            recovery: Space { bytes: 9, inodes: 1 },
        },
    ).expect("valid synthetic request");

    let allocation_unit = 8;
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
