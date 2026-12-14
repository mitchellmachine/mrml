//! Read-only TLS declaration report for the digest-pinned Doors std sample.

#![forbid(unsafe_code)]

use std::{fs::File, io::Read, ops::Range};

use mrml_crypto::Sha256;
use mrml_kernel::{PeFileInspection, PeFileSection};
use mrml_windows_compat_pe::MAX_CONSOLE_PE_BYTES;

const SAMPLE_PATH: &str = "target/doors/readiness/std-console.exe";
const SAMPLE_BYTES: usize = 525_824;
const SAMPLE_SHA256: [u8; 32] = [
    0x65, 0xd7, 0xe7, 0x50, 0xf7, 0xb6, 0xf3, 0xfd, 0x84, 0xfb, 0x91, 0x13, 0xb2, 0xc3, 0xa5, 0x31,
    0x6a, 0xd0, 0x8f, 0x93, 0x0e, 0x65, 0x72, 0xb9, 0xcf, 0x5a, 0x9f, 0xe0, 0x4d, 0xa2, 0xc5, 0xaf,
];
// The preferred image base is part of the published, digest-bound sample
// record. PeFileInspection deliberately does not expose a loader base.
const PREFERRED_IMAGE_BASE: u64 = 0x1_4000_0000;
const TLS_DIRECTORY_INDEX: usize = 9;
const TLS_DIRECTORY_BYTES: u32 = 40;
const TLS_ALIGNMENT_8: u32 = 0x0040_0000;

fn main() -> Result<(), String> {
    if std::env::args_os().nth(1).is_some() {
        return Err(format!("this report reads only {SAMPLE_PATH}"));
    }
    let mut bytes = Vec::new();
    File::open(SAMPLE_PATH)
        .and_then(|file| file.take(SAMPLE_BYTES as u64 + 1).read_to_end(&mut bytes))
        .map_err(|error| format!("open the documented sample: {error}"))?;
    print_inventory(&bytes)
}

fn checked_sample(bytes: &[u8]) -> Result<PeFileInspection<'_>, String> {
    if bytes.len() != SAMPLE_BYTES || Sha256::digest(bytes) != SAMPLE_SHA256 {
        return Err("file differs from the digest-pinned Doors std sample".into());
    }
    PeFileInspection::parse(bytes, MAX_CONSOLE_PE_BYTES)
        .map_err(|error| format!("checked PE layout: {error:?}"))
}

fn image_rva(address: u64) -> Result<u32, &'static str> {
    address
        .checked_sub(PREFERRED_IMAGE_BASE)
        .and_then(|rva| u32::try_from(rva).ok())
        .ok_or("TLS address does not describe an image-relative location")
}

fn checked_region(start: u32, size: u32) -> Result<Range<u32>, &'static str> {
    start
        .checked_add(size)
        .filter(|&end| end > start)
        .map(|end| start..end)
        .ok_or("empty or unrepresentable TLS region")
}

fn declared_sizes(
    initialized: &Range<u32>,
    zero_fill: u32,
    characteristics: u32,
) -> Result<(u32, u32), &'static str> {
    if characteristics != TLS_ALIGNMENT_8 || !initialized.start.is_multiple_of(8) {
        return Err("unsupported TLS alignment declaration");
    }
    let initialized_bytes = initialized
        .end
        .checked_sub(initialized.start)
        .filter(|&size| size != 0)
        .ok_or("unsupported initialized TLS extent")?;
    let total = initialized_bytes
        .checked_add(zero_fill)
        .filter(|&size| size <= MAX_CONSOLE_PE_BYTES)
        .ok_or("TLS template exceeds the inspection limit")?;
    Ok((initialized_bytes, total))
}

/// Finds one checked data section covering the complete metadata extent.
/// Section numbers are one based, matching COFF inspection output.
fn containing_section(
    image: &PeFileInspection<'_>,
    range: &Range<u32>,
    writable: Option<bool>,
    file_backed: bool,
) -> Result<(usize, PeFileSection), String> {
    for index in 0..image.section_count() {
        let checked = image
            .section(index)
            .map_err(|error| format!("checked PE section: {error:?}"))?;
        let section = checked.section;
        let extent = if file_backed {
            checked.logical_size.min(section.file_size())
        } else {
            checked.logical_size
        };
        let start = section.virtual_address();
        if range.start >= start && range.end <= start + extent {
            if section.readable()
                && !section.executable()
                && writable.is_none_or(|expected| expected == section.writable())
            {
                return Ok((index + 1, checked));
            }
            break;
        }
    }
    Err(format!(
        "TLS extent {:#x}..{:#x} lacks a supported checked data section",
        range.start, range.end,
    ))
}

fn print_inventory(bytes: &[u8]) -> Result<(), String> {
    let image = checked_sample(bytes)?;
    let (directory_rva, size) = image
        .data_directories()
        .nth(TLS_DIRECTORY_INDEX)
        .ok_or("absent TLS data directory")?;
    if size != TLS_DIRECTORY_BYTES || !directory_rva.is_multiple_of(8) {
        return Err("unsupported PE32+ TLS directory extent".into());
    }
    let directory = checked_region(directory_rva, size)?;
    let (directory_section, _) = containing_section(&image, &directory, Some(false), true)?;
    let data = image
        .read_only_data(directory_rva, size)
        .map_err(|error| format!("read-only TLS directory: {error:?}"))?;
    let ([start, end, index, callbacks, flags], []) = data.as_chunks::<8>() else {
        return Err("unexpected PE32+ TLS directory layout".into());
    };
    let ([zero_fill, characteristics], []) = flags.as_chunks::<4>() else {
        return Err("unexpected PE32+ TLS flag layout".into());
    };
    let zero_fill = u32::from_le_bytes(*zero_fill);
    let characteristics = u32::from_le_bytes(*characteristics);
    let initialized = image_rva(u64::from_le_bytes(*start))?..image_rva(u64::from_le_bytes(*end))?;
    let (initialized_bytes, total_bytes) =
        declared_sizes(&initialized, zero_fill, characteristics)?;
    let (template_section, template) = containing_section(&image, &initialized, None, true)?;
    let file_start =
        template.section.file_offset() + (initialized.start - template.section.virtual_address());

    let index_rva = image_rva(u64::from_le_bytes(*index))?;
    if !index_rva.is_multiple_of(4) {
        return Err("unaligned TLS index slot".into());
    }
    let index = checked_region(index_rva, 4)?;
    let (index_section, _) = containing_section(&image, &index, Some(true), false)?;

    // Check only the list address and section extent. Never read any entry.
    let callbacks = u64::from_le_bytes(*callbacks);
    let callback_section = if callbacks == 0 {
        None
    } else {
        let callback_rva = image_rva(callbacks)?;
        if !callback_rva.is_multiple_of(8) {
            return Err("unaligned TLS callback-list address".into());
        }
        let slot = checked_region(callback_rva, 8)?;
        Some(containing_section(&image, &slot, Some(false), true)?.0)
    };

    println!(
        "tls_directory_rva={:#x}..{:#x} section={directory_section} intent=R",
        directory.start, directory.end,
    );
    let template_intent = if template.section.writable() {
        "RW"
    } else {
        "R"
    };
    println!(
        "initialized_rva={:#x}..{:#x} file={:#x}..{:#x} bytes={initialized_bytes} section={template_section} intent={template_intent}",
        initialized.start,
        initialized.end,
        file_start,
        file_start + initialized_bytes,
    );
    println!("declared_zero_fill_bytes={zero_fill} declared_total_bytes={total_bytes} alignment=8");
    println!(
        "index_rva={:#x}..{:#x} section={index_section} intent=RW",
        index.start, index.end,
    );
    if let Some(section) = callback_section {
        println!("callback_list_address=present section={section} intent=R");
    } else {
        println!("callback_list_address=absent");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn requires_the_pinned_sample_before_pe_inspection() {
        assert_eq!(
            checked_sample(&[]).err().as_deref(),
            Some("file differs from the digest-pinned Doors std sample"),
        );
    }

    #[test]
    fn keeps_initialized_extent_and_declared_zero_fill_distinct() {
        assert_eq!(
            declared_sizes(&(0x3000..0x3060), 16, TLS_ALIGNMENT_8),
            Ok((96, 112))
        );
        assert_eq!(
            declared_sizes(&(0x3000..0x3060), 0, 0x0050_0000),
            Err("unsupported TLS alignment declaration"),
        );
    }
}
