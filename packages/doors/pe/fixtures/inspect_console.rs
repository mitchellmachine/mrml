//! Hosted replay of the exact first-party Windows console reference image.

#![forbid(unsafe_code)]

use mrml_kernel::{MAX_KERNEL_IMAGE_BYTES, MAX_SERVICE_IMAGE_BYTES, PeError, PeImage};
use mrml_windows_compat_pe::{ConsolePePlan, MAX_CONSOLE_PE_BYTES};
use std::fs::File;
use std::io::Read;

fn main() -> Result<(), String> {
    let mut args = std::env::args_os().skip(1);
    let path = args
        .next()
        .filter(|_| args.next().is_none())
        .ok_or("expected the path of the first-party console fixture")?;
    let mut bytes = Vec::new();
    File::open(path)
        .and_then(|file| {
            file.take(u64::from(MAX_CONSOLE_PE_BYTES) + 1)
                .read_to_end(&mut bytes)
        })
        .map_err(|error| error.to_string())?;
    let plan = ConsolePePlan::from_bytes(&bytes)
        .map_err(|error| format!("fixture inspection refused: {error:?}"))?;
    println!(
        "entry_rva={:#x} image_size={:#x}",
        plan.entry_rva(),
        plan.image_size()
    );
    for binding in plan.bindings() {
        println!("{:?} iat_rva={:#x}", binding.operation, binding.iat_rva);
    }
    let ordinary_parsers = [
        ("PeImage::parse", PeImage::parse(&bytes).err()),
        (
            "PeImage::parse_with_limit[kernel]",
            PeImage::parse_with_limit(&bytes, MAX_KERNEL_IMAGE_BYTES).err(),
        ),
        (
            "PeImage::parse_with_limit[service]",
            PeImage::parse_with_limit(&bytes, MAX_SERVICE_IMAGE_BYTES).err(),
        ),
    ];
    for (name, refusal) in ordinary_parsers {
        if refusal != Some(PeError::UnsupportedImports) {
            return Err(format!(
                "{name} expected UnsupportedImports, got {refusal:?}"
            ));
        }
        println!("{name}=UnsupportedImports");
    }
    Ok(())
}
