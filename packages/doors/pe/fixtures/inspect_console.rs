//! Hosted replay of the exact first-party Windows console reference image.

#![forbid(unsafe_code)]

use mrml_kernel::{MAX_KERNEL_IMAGE_BYTES, MAX_SERVICE_IMAGE_BYTES, PAGE_SIZE, PeError, PeImage};
use mrml_windows_compat_pe::{ConsolePePlan, MAX_CONSOLE_PE_BYTES};
use std::fs::File;
use std::io::Read;
use std::ops::Range;

fn main() -> Result<(), String> {
    let mut args = std::env::args_os().skip(1);
    const USAGE: &str = "expected [--page-references|--layout|--page-coverage 0xRVA] and the first-party console fixture path";
    let first = args.next().ok_or(USAGE)?;
    let include_pages = first == "--page-references";
    let include_layout = first == "--layout";
    let coverage_rva = if first == "--page-coverage" {
        let value = args.next().ok_or(USAGE)?;
        let hex = value
            .to_str()
            .and_then(|value| value.strip_prefix("0x"))
            .ok_or(USAGE)?;
        Some(u32::from_str_radix(hex, 16).map_err(|_| USAGE)?)
    } else {
        None
    };
    let path = if include_pages || include_layout || coverage_rva.is_some() {
        args.next().ok_or(USAGE)?
    } else {
        first
    };
    if args.next().is_some() {
        return Err(USAGE.into());
    }
    let mut bytes = Vec::new();
    File::open(path)
        .and_then(|file| {
            file.take(u64::from(MAX_CONSOLE_PE_BYTES) + 1)
                .read_to_end(&mut bytes)
        })
        .map_err(|error| error.to_string())?;
    let plan = ConsolePePlan::from_bytes(&bytes)
        .map_err(|error| format!("fixture inspection refused: {error:?}"))?;
    if let Some(page_rva) = coverage_rva {
        let layout = plan.layout();
        let spans = layout
            .page_coverage(page_rva)
            .map_err(|error| format!("page coverage refused: {error:?}"))?;
        for span in spans {
            println!(
                "page_rva={page_rva:#x} rva={:#x}..{:#x} coverage={:?}",
                span.rva.start, span.rva.end, span.kind,
            );
        }
        return Ok(());
    }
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
    if include_pages {
        let references = plan
            .page_references()
            .map_err(|error| format!("page reference refused: {error:?}"))?;
        println!(
            "entry_page_rva={:#x} backed_rva={:#x}..{:#x} intent={:?}",
            references.entry.page_rva,
            references.entry.file_backed_rva.start,
            references.entry.file_backed_rva.end,
            references.entry.section_intent,
        );
        println!(
            "backed_iat_rva={:#x}..{:#x}",
            references.file_backed_iat.start, references.file_backed_iat.end
        );
        for page in references.imports {
            println!(
                "{:?} slot_page_rva={:#x} backed_rva={:#x}..{:#x} intent={:?}",
                page.binding.operation,
                page.span.page_rva,
                page.span.file_backed_rva.start,
                page.span.file_backed_rva.end,
                page.span.section_intent,
            );
        }
    }
    if include_layout {
        print_layout(&plan)?;
    }
    Ok(())
}

fn print_layout(plan: &ConsolePePlan<'_>) -> Result<(), String> {
    let display = |range: Range<u32>| format!("{:#x}..{:#x}", range.start, range.end);
    let layout = plan.layout();
    println!(
        "header_file_backed_rva={}",
        display(layout.header_file_backed_rva())
    );
    for (index, section) in layout.sections().enumerate() {
        let section = section.map_err(|error| format!("section inspection refused: {error:?}"))?;
        println!(
            "section={index} logical_rva={} raw_file={} backed_rva={} zero_fill_rva={} intent={:?}",
            display(section.logical_rva),
            display(section.raw_file),
            display(section.file_backed_rva),
            display(section.zero_fill_rva),
            section.intent,
        );
    }
    for page_rva in (0..plan.image_size()).step_by(PAGE_SIZE as usize) {
        let intent = layout
            .page_intent(page_rva)
            .map_err(|error| format!("page intent refused: {error:?}"))?;
        println!("page_rva={page_rva:#x} intent={intent:?}");
    }
    Ok(())
}
