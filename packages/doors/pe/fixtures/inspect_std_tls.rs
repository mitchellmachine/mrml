//! Hosted startup inspection and local TLS scratch for the pinned Doors std sample.

#![forbid(unsafe_code)]

use std::{fs::File, io::Read, ops::Range};

use mrml_crypto::Sha256;
use mrml_kernel::{PeFileInspection, PeFileSection};
use mrml_windows_compat_pe::{ConsolePeError, ConsolePePlan, MAX_CONSOLE_PE_BYTES};

const SAMPLE_PATH: &str = "target/doors/readiness/std-console.exe";
const SAMPLE_BYTES: usize = 525_824;
const SAMPLE_SHA256: [u8; 32] = [
    0x65, 0xd7, 0xe7, 0x50, 0xf7, 0xb6, 0xf3, 0xfd, 0x84, 0xfb, 0x91, 0x13, 0xb2, 0xc3, 0xa5, 0x31,
    0x6a, 0xd0, 0x8f, 0x93, 0x0e, 0x65, 0x72, 0xb9, 0xcf, 0x5a, 0x9f, 0xe0, 0x4d, 0xa2, 0xc5, 0xaf,
];
// The preferred image base is part of the published, digest-bound sample
// record. PeFileInspection deliberately does not expose a loader base.
const PREFERRED_IMAGE_BASE: u64 = 0x1_4000_0000;
const IMPORT_DIRECTORY_INDEX: usize = 1;
const TLS_DIRECTORY_INDEX: usize = 9;
const IAT_DIRECTORY_INDEX: usize = 12;
const TLS_DIRECTORY_BYTES: u32 = 40;
const TLS_ALIGNMENT_8: u32 = 0x0040_0000;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct TlsLayout {
    initialized_bytes: u32,
    zero_fill_bytes: u32,
    declared_alignment: u32,
}

impl TlsLayout {
    fn total_bytes(self) -> u32 {
        self.initialized_bytes + self.zero_fill_bytes
    }
}

struct CheckedTlsTemplate<'a> {
    initialized: &'a [u8],
    layout: TlsLayout,
}

#[derive(Debug, Eq, PartialEq)]
struct TlsScratchTooShort {
    required: usize,
    provided: usize,
}

struct LocalTls<'a> {
    scratch: &'a mut [u8],
    layout: TlsLayout,
}

impl CheckedTlsTemplate<'_> {
    fn initialize<'a>(&self, scratch: &'a mut [u8]) -> Result<LocalTls<'a>, TlsScratchTooShort> {
        let required = self.layout.total_bytes() as usize;
        let provided = scratch.len();
        let scratch = scratch
            .get_mut(..required)
            .ok_or(TlsScratchTooShort { required, provided })?;
        let (initialized, tail) = scratch.split_at_mut(self.initialized.len());
        initialized.copy_from_slice(self.initialized);
        tail.fill(0);
        Ok(LocalTls {
            scratch,
            layout: self.layout,
        })
    }
}

impl LocalTls<'_> {
    fn bytes(&self) -> &[u8] {
        self.scratch
    }

    /// Clear only the borrowed extent and end this local session.
    fn release(self) {
        self.scratch.fill(0);
    }
}

struct TlsInventory<'a> {
    directory: Range<u32>,
    directory_section: usize,
    initialized: Range<u32>,
    file_range: Range<u32>,
    template_section: usize,
    template_writable: bool,
    template: CheckedTlsTemplate<'a>,
    index: Range<u32>,
    index_section: usize,
    callback_section: Option<usize>,
}

fn main() -> Result<(), String> {
    let mut args = std::env::args_os().skip(1);
    match args.next() {
        None => print_inventory(&read_sample()?),
        Some(flag) if flag == "--startup" && args.next().is_none() => {
            print_startup_inventory(&read_sample()?)
        }
        Some(flag) if flag == "--tls-template" && args.next().is_none() => {
            print_tls_template(&read_sample()?)
        }
        _ => Err(format!(
            "expected no arguments, --startup, or --tls-template; this fixture reads only {SAMPLE_PATH}"
        )),
    }
}

fn read_sample() -> Result<Vec<u8>, String> {
    let mut bytes = Vec::new();
    File::open(SAMPLE_PATH)
        .and_then(|file| file.take(SAMPLE_BYTES as u64 + 1).read_to_end(&mut bytes))
        .map_err(|error| format!("open the documented sample: {error}"))?;
    Ok(bytes)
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
        .ok_or("empty or unrepresentable PE metadata region")
}

fn file_backed_directory(image: &PeFileInspection<'_>, index: usize) -> Result<Range<u32>, String> {
    let (rva, size) = image
        .data_directories()
        .nth(index)
        .ok_or_else(|| format!("absent PE directory {index}"))?;
    let range = checked_region(rva, size)?;
    image
        .read_only_data(rva, size)
        .map_err(|error| format!("read-only PE directory {index}: {error:?}"))?;
    Ok(range)
}

fn print_startup_inventory(bytes: &[u8]) -> Result<(), String> {
    let image = checked_sample(bytes)?;
    let imports = file_backed_directory(&image, IMPORT_DIRECTORY_INDEX)?;
    let iat = file_backed_directory(&image, IAT_DIRECTORY_INDEX)?;
    let tls = file_backed_directory(&image, TLS_DIRECTORY_INDEX)?;
    match ConsolePePlan::from_bytes(bytes) {
        Err(ConsolePeError::ImportShape) => {}
        Err(error) => return Err(format!("unexpected default console refusal: {error:?}")),
        Ok(_) => return Err("the default Doors console profile accepted the wider sample".into()),
    }

    println!("entry_rva={:#x} entry=file_backed_rx", image.entry_rva());
    println!(
        "import_directory_rva={:#x}..{:#x} iat_rva={:#x}..{:#x} tls_directory_rva={:#x}..{:#x} storage=file_backed_read_only",
        imports.start, imports.end, iat.start, iat.end, tls.start, tls.end,
    );
    println!("default_console_profile=ImportShape");
    println!("remaining_startup_requirements=thread_tls_initialization,crt_startup_and_exit");
    Ok(())
}

fn declared_layout(
    initialized: &Range<u32>,
    zero_fill: u32,
    characteristics: u32,
) -> Result<TlsLayout, &'static str> {
    if characteristics != TLS_ALIGNMENT_8 || !initialized.start.is_multiple_of(8) {
        return Err("unsupported TLS alignment declaration");
    }
    let initialized_bytes = initialized
        .end
        .checked_sub(initialized.start)
        .filter(|&size| size != 0)
        .ok_or("unsupported initialized TLS extent")?;
    initialized_bytes
        .checked_add(zero_fill)
        .filter(|&size| size <= MAX_CONSOLE_PE_BYTES)
        .ok_or("TLS template exceeds the inspection limit")?;
    Ok(TlsLayout {
        initialized_bytes,
        zero_fill_bytes: zero_fill,
        declared_alignment: 8,
    })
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

fn check_tls(bytes: &[u8]) -> Result<TlsInventory<'_>, String> {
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
    let layout = declared_layout(&initialized, zero_fill, characteristics)?;
    let (template_section, template) = containing_section(&image, &initialized, None, true)?;
    let file_start = template
        .section
        .file_offset()
        .checked_add(initialized.start - template.section.virtual_address())
        .ok_or("unrepresentable TLS template file offset")?;
    let file_range = checked_region(file_start, layout.initialized_bytes)?;
    // The checked section covers the entire logical, file-backed template.
    // Borrow it from the same digest-checked input that declares this layout.
    let template_bytes = bytes
        .get(file_range.start as usize..file_range.end as usize)
        .ok_or("TLS template is outside the checked input")?;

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

    Ok(TlsInventory {
        directory,
        directory_section,
        initialized,
        file_range,
        template_section,
        template_writable: template.section.writable(),
        template: CheckedTlsTemplate {
            initialized: template_bytes,
            layout,
        },
        index,
        index_section,
        callback_section,
    })
}

fn print_inventory(bytes: &[u8]) -> Result<(), String> {
    let TlsInventory {
        directory,
        directory_section,
        initialized,
        file_range,
        template_section,
        template_writable,
        template,
        index,
        index_section,
        callback_section,
    } = check_tls(bytes)?;
    let TlsLayout {
        initialized_bytes,
        zero_fill_bytes,
        declared_alignment,
    } = template.layout;
    let total_bytes = template.layout.total_bytes();
    println!(
        "tls_directory_rva={:#x}..{:#x} section={directory_section} intent=R",
        directory.start, directory.end,
    );
    let template_intent = if template_writable { "RW" } else { "R" };
    println!(
        "initialized_rva={:#x}..{:#x} file={:#x}..{:#x} bytes={initialized_bytes} section={template_section} intent={template_intent}",
        initialized.start, initialized.end, file_range.start, file_range.end,
    );
    println!(
        "declared_zero_fill_bytes={zero_fill_bytes} declared_total_bytes={total_bytes} alignment={declared_alignment}"
    );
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

fn print_tls_template(bytes: &[u8]) -> Result<(), String> {
    let template = check_tls(bytes)?.template;
    let mut scratch = vec![0xa5; template.layout.total_bytes() as usize];
    let local = template
        .initialize(&mut scratch)
        .map_err(|error| format!("TLS scratch: {error:?}"))?;
    let layout = local.layout;
    let (initialized, tail) = local.bytes().split_at(layout.initialized_bytes as usize);
    if initialized != template.initialized || tail.iter().any(|&byte| byte != 0) {
        return Err("local TLS scratch differs from the checked template".into());
    }
    local.release();
    if scratch.iter().any(|&byte| byte != 0) {
        return Err("local TLS scratch did not clear on release".into());
    }
    println!(
        "local_tls_initialized_bytes={} zero_fill_bytes={} total_bytes={} declared_alignment={} scratch=cleared_on_release",
        layout.initialized_bytes,
        layout.zero_fill_bytes,
        layout.total_bytes(),
        layout.declared_alignment,
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exact_sample_has_file_backed_x64_exception_directory() {
        const EXCEPTION_DIRECTORY_INDEX: usize = 3;
        let bytes = read_sample().expect("the comparison fixture");
        let image = checked_sample(&bytes).expect("the digest-pinned PE layout");
        assert_eq!(
            file_backed_directory(&image, EXCEPTION_DIRECTORY_INDEX),
            Ok(0x47000..0x483e0),
        );
    }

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
            declared_layout(&(0x3000..0x3060), 16, TLS_ALIGNMENT_8),
            Ok(TlsLayout {
                initialized_bytes: 96,
                zero_fill_bytes: 16,
                declared_alignment: 8,
            }),
        );
        assert_eq!(
            declared_layout(&(0x3000..0x3060), 0, 0x0050_0000),
            Err("unsupported TLS alignment declaration"),
        );
    }

    #[test]
    fn pinned_template_checks_short_scratch_then_retries_exact_fit() {
        let bytes = read_sample().expect("the comparison fixture");
        let checked = check_tls(&bytes).expect("the checked TLS template");
        let mut scratch = [0xa5; 98];
        assert_eq!(
            checked.template.initialize(&mut scratch[1..96]).err(),
            Some(TlsScratchTooShort {
                required: 96,
                provided: 95,
            }),
        );
        assert_eq!(scratch, [0xa5; 98]);
        let local = checked
            .template
            .initialize(&mut scratch[1..97])
            .expect("96 bytes fit");
        assert_eq!(local.bytes(), &bytes[0x44c00..0x44c60]);
        assert_eq!(
            local.layout,
            TlsLayout {
                initialized_bytes: 96,
                zero_fill_bytes: 0,
                declared_alignment: 8,
            },
        );
        local.release();
        assert_eq!(scratch[1..97], [0; 96]);
        assert_eq!([scratch[0], scratch[97]], [0xa5; 2]);
    }

    #[test]
    fn local_sessions_keep_independent_bytes_and_can_reuse_released_scratch() {
        let bytes = read_sample().expect("the comparison fixture");
        let template = check_tls(&bytes)
            .expect("the checked TLS template")
            .template;
        let expected = &bytes[0x44c00..0x44c60];
        let mut first = [0xa5; 98];
        let mut peer = [0x5a; 98];
        // The first caller lends more than required, retaining its suffix guard.
        let local = template.initialize(&mut first[1..]).expect("local session");
        let other = template.initialize(&mut peer[1..97]).expect("peer session");
        assert_eq!(local.bytes(), expected);
        assert_eq!(other.bytes(), expected);

        local.release();
        assert_eq!(first[1..97], [0; 96]);
        assert_eq!([first[0], first[97]], [0xa5; 2]);
        assert_eq!(other.bytes(), expected);
        let replacement = template
            .initialize(&mut first[1..97])
            .expect("reused scratch");
        assert_eq!(replacement.bytes(), expected);

        other.release();
        assert_eq!(replacement.bytes(), expected);
        assert_eq!(peer[1..97], [0; 96]);
        assert_eq!([peer[0], peer[97]], [0x5a; 2]);
        replacement.release();
    }

    #[test]
    fn declared_tail_is_zeroed_and_surplus_scratch_preserved() {
        let initialized = [0x11, 0x22, 0x33, 0x44];
        let template = CheckedTlsTemplate {
            initialized: &initialized,
            layout: declared_layout(&(0x3000..0x3004), 3, TLS_ALIGNMENT_8)
                .expect("bounded fixture layout"),
        };
        let mut scratch = [0xa5; 10];
        assert_eq!(
            template.initialize(&mut scratch[1..7]).err(),
            Some(TlsScratchTooShort {
                required: 7,
                provided: 6,
            }),
        );
        assert_eq!(scratch, [0xa5; 10]);
        let local = template
            .initialize(&mut scratch[1..])
            .expect("seven bytes fit");
        assert_eq!(local.bytes(), [0x11, 0x22, 0x33, 0x44, 0, 0, 0]);
        local.release();
        assert_eq!(scratch[1..8], [0; 7]);
        assert_eq!([scratch[0], scratch[8], scratch[9]], [0xa5; 3]);
    }
}
