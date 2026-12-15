//! Standalone command for the same argument-only preview as hosted Gitd.

use std::process::ExitCode;

#[path = "../src/mirror_head_inventory.rs"]
pub mod mirror_head_inventory;
#[path = "../src/mirror_intake_preview.rs"]
pub mod mirror_intake_preview;

fn main() -> ExitCode {
    let (record, status) = mirror_intake_preview::render(std::env::args_os().skip(1));
    println!("{record}");
    ExitCode::from(status)
}
