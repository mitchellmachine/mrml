use super::*;
use mrml_kernel::{MAX_KERNEL_IMAGE_BYTES, MAX_SERVICE_IMAGE_BYTES, PeImage};

const PE: usize = 0x80;
const OPTIONAL: usize = PE + 24;
const SECTIONS: usize = OPTIONAL + 240;
const TEXT_RAW: usize = 0x200;
const DATA_RAW: usize = 0x400;
const DATA_RVA: u32 = 0x2000;

fn write_u16(bytes: &mut [u8], at: usize, value: u16) {
    bytes[at..at + 2].copy_from_slice(&value.to_le_bytes());
}

fn write_u32(bytes: &mut [u8], at: usize, value: u32) {
    bytes[at..at + 4].copy_from_slice(&value.to_le_bytes());
}

fn write_u64(bytes: &mut [u8], at: usize, value: u64) {
    bytes[at..at + 8].copy_from_slice(&value.to_le_bytes());
}

fn section(
    bytes: &mut [u8],
    offset: usize,
    name: &[u8],
    address: u32,
    raw_offset: usize,
    flags: u32,
) {
    bytes[offset..offset + name.len()].copy_from_slice(name);
    write_u32(bytes, offset + 8, 0x200);
    write_u32(bytes, offset + 12, address);
    write_u32(bytes, offset + 16, 0x200);
    write_u32(bytes, offset + 20, raw_offset as u32);
    write_u32(bytes, offset + 36, flags);
}

/// Builds independent, well-formed synthetic PE32+ inputs for offline checks.
fn console_image(module: &[u8], names: [&[u8]; 3]) -> [u8; 0x600] {
    let mut bytes = [0; 0x600];
    bytes[..2].copy_from_slice(b"MZ");
    write_u32(&mut bytes, 0x3c, PE as u32);
    bytes[PE..PE + 4].copy_from_slice(b"PE\0\0");
    write_u16(&mut bytes, PE + 4, 0x8664);
    write_u16(&mut bytes, PE + 6, 2);
    write_u16(&mut bytes, PE + 20, 240);
    write_u16(&mut bytes, PE + 22, 0x22);
    write_u16(&mut bytes, OPTIONAL, 0x20b);
    write_u32(&mut bytes, OPTIONAL + 4, 0x200);
    write_u32(&mut bytes, OPTIONAL + 8, 0x200);
    write_u32(&mut bytes, OPTIONAL + 16, 0x1000);
    write_u32(&mut bytes, OPTIONAL + 20, 0x1000);
    write_u64(&mut bytes, OPTIONAL + 24, 0x1_4000_0000);
    write_u32(&mut bytes, OPTIONAL + 32, 0x1000);
    write_u32(&mut bytes, OPTIONAL + 36, 0x200);
    write_u16(&mut bytes, OPTIONAL + 40, 6);
    write_u16(&mut bytes, OPTIONAL + 48, 6);
    write_u32(&mut bytes, OPTIONAL + 56, 0x3000);
    write_u32(&mut bytes, OPTIONAL + 60, 0x200);
    write_u16(&mut bytes, OPTIONAL + 68, 3);
    write_u16(&mut bytes, OPTIONAL + 70, 0x100);
    write_u64(&mut bytes, OPTIONAL + 72, 0x100000);
    write_u64(&mut bytes, OPTIONAL + 80, 0x1000);
    write_u64(&mut bytes, OPTIONAL + 88, 0x100000);
    write_u64(&mut bytes, OPTIONAL + 96, 0x1000);
    write_u32(&mut bytes, OPTIONAL + 108, 16);
    write_u32(&mut bytes, OPTIONAL + 120, DATA_RVA);
    write_u32(&mut bytes, OPTIONAL + 124, 40);
    write_u32(&mut bytes, OPTIONAL + 208, DATA_RVA + 0x60);
    write_u32(&mut bytes, OPTIONAL + 212, 32);

    section(
        &mut bytes,
        SECTIONS,
        b".text",
        0x1000,
        TEXT_RAW,
        0x6000_0020,
    );
    section(
        &mut bytes,
        SECTIONS + 40,
        b".rdata",
        DATA_RVA,
        DATA_RAW,
        0x4000_0040,
    );
    bytes[TEXT_RAW..TEXT_RAW + 3].copy_from_slice(&[0x31, 0xc0, 0xc3]);

    write_u32(&mut bytes, DATA_RAW, DATA_RVA + 0x40);
    write_u32(&mut bytes, DATA_RAW + 12, DATA_RVA + 0x80);
    write_u32(&mut bytes, DATA_RAW + 16, DATA_RVA + 0x60);
    bytes[DATA_RAW + 0x80..DATA_RAW + 0x80 + module.len()].copy_from_slice(module);
    for (index, name) in names.into_iter().enumerate() {
        let offset = 0xa0 + index * 0x20;
        let rva = u64::from(DATA_RVA) + offset as u64;
        write_u64(&mut bytes, DATA_RAW + 0x40 + index * 8, rva);
        write_u64(&mut bytes, DATA_RAW + 0x60 + index * 8, rva);
        bytes[DATA_RAW + offset + 2..DATA_RAW + offset + 2 + name.len()].copy_from_slice(name);
    }
    bytes
}

const SUPPORTED: [&[u8]; 3] = [b"ExitProcess", b"GetStdHandle", b"WriteFile"];

#[test]
fn partitions_checked_coverage_into_exact_page_local_rva_spans() {
    use ConsoleCoverageKind::{FileBacked, Unclassified, ZeroFill};

    let mut bytes = console_image(b"kernel32.dll", SUPPORTED);
    write_u32(&mut bytes, OPTIONAL + 56, 0x5000);
    write_u32(&mut bytes, SECTIONS + 8, 0x40);
    write_u32(&mut bytes, SECTIONS + 40 + 8, 0x1300);
    let plan = ConsolePePlan::from_bytes(&bytes).unwrap();
    let layout = plan.layout();
    for (page, expected) in [
        (
            0,
            &[(0..0x200, FileBacked), (0x200..0x1000, Unclassified)][..],
        ),
        (
            0x1000,
            &[(0x1000..0x1040, FileBacked), (0x1040..0x2000, Unclassified)][..],
        ),
        (
            0x2000,
            &[(0x2000..0x2200, FileBacked), (0x2200..0x3000, ZeroFill)][..],
        ),
        (
            0x3000,
            &[(0x3000..0x3300, ZeroFill), (0x3300..0x4000, Unclassified)][..],
        ),
        (0x4000, &[(0x4000..0x5000, Unclassified)][..]),
    ] {
        let spans = layout
            .page_coverage(page)
            .unwrap()
            .map(|span| (span.rva, span.kind));
        assert!(
            spans.eq(expected.iter().cloned()),
            "unexpected spans at {page:#x}"
        );
    }
    assert!(matches!(
        layout.page_coverage(1),
        Err(PeError::InvalidSection)
    ));
    assert!(matches!(
        layout.page_coverage(0x5000),
        Err(PeError::InvalidSection)
    ));
}

#[test]
fn describes_file_backing_zero_fill_and_unclassified_pages_separately() {
    let mut bytes = console_image(b"kernel32.dll", SUPPORTED);
    write_u16(&mut bytes, PE + 6, 3);
    write_u32(&mut bytes, OPTIONAL + 56, 0x6000);
    write_u32(&mut bytes, SECTIONS + 8, 0x40);
    write_u32(&mut bytes, SECTIONS + 40 + 8, 0x1300);
    section(&mut bytes, SECTIONS + 80, b".bss", 0x4000, 0, 0xc000_0080);
    write_u32(&mut bytes, SECTIONS + 80 + 16, 0);

    let plan = ConsolePePlan::from_bytes(&bytes).unwrap();
    let layout = plan.layout();
    assert_eq!(layout.header_file_backed_rva(), 0..0x200);
    let mut sections = layout.sections();
    assert_eq!(sections.len(), 3);
    assert_eq!(
        sections.next().unwrap().unwrap(),
        ConsoleSectionLayout {
            logical_rva: 0x1000..0x1040,
            raw_file: 0x200..0x400,
            file_backed_rva: 0x1000..0x1040,
            zero_fill_rva: 0x1040..0x1040,
            intent: ConsoleSectionIntent::ReadExecute,
        }
    );
    assert_eq!(
        sections.next().unwrap().unwrap(),
        ConsoleSectionLayout {
            logical_rva: 0x2000..0x3300,
            raw_file: 0x400..0x600,
            file_backed_rva: 0x2000..0x2200,
            zero_fill_rva: 0x2200..0x3300,
            intent: ConsoleSectionIntent::ReadOnly,
        }
    );
    assert_eq!(
        sections.next().unwrap().unwrap(),
        ConsoleSectionLayout {
            logical_rva: 0x4000..0x4200,
            raw_file: 0..0,
            file_backed_rva: 0x4000..0x4000,
            zero_fill_rva: 0x4000..0x4200,
            intent: ConsoleSectionIntent::ReadWrite,
        }
    );
    assert!(sections.next().is_none());
    assert_eq!(
        layout.page_intent(0),
        Ok(ConsolePageIntent::Uniform(ConsoleSectionIntent::ReadOnly))
    );
    assert_eq!(
        layout.page_intent(0x3000),
        Ok(ConsolePageIntent::Uniform(ConsoleSectionIntent::ReadOnly))
    );
    assert_eq!(
        layout.page_intent(0x4000),
        Ok(ConsolePageIntent::Uniform(ConsoleSectionIntent::ReadWrite))
    );
    assert_eq!(
        layout.page_intent(0x5000),
        Ok(ConsolePageIntent::Unclassified)
    );
    assert_eq!(layout.page_intent(0x5001), Err(PeError::InvalidSection));
    assert_eq!(layout.page_intent(0x6000), Err(PeError::InvalidSection));
    assert_eq!(layout.page_intent(u32::MAX), Err(PeError::InvalidSection));
}

#[test]
fn associates_the_entry_and_symbolic_slots_with_checked_file_backed_pages() {
    let bytes = console_image(b"Kernel32.DLL", SUPPORTED);
    let plan = ConsolePePlan::from_bytes(&bytes).unwrap();
    let pages = plan.page_references().unwrap();
    assert_eq!(
        pages.entry,
        ConsolePageSpan {
            page_rva: 0x1000,
            file_backed_rva: 0x1000..0x1001,
            section_intent: ConsoleSectionIntent::ReadExecute,
        }
    );
    assert_eq!(pages.file_backed_iat, 0x2060..0x2080);
    for (import, binding) in pages.imports.into_iter().zip(plan.bindings()) {
        assert_eq!(import.binding, *binding);
        assert_eq!(
            import.span,
            ConsolePageSpan {
                page_rva: DATA_RVA,
                file_backed_rva: binding.iat_rva..binding.iat_rva + 8,
                section_intent: ConsoleSectionIntent::ReadOnly,
            }
        );
    }
}

#[test]
fn associates_slots_on_both_pages_of_a_file_backed_address_table() {
    let original = console_image(b"kernel32.dll", SUPPORTED);
    let mut bytes = [0; 0x1600];
    bytes[..original.len()].copy_from_slice(&original);
    write_u32(&mut bytes, OPTIONAL + 56, 0x4000);
    write_u32(&mut bytes, SECTIONS + 40 + 8, 0x1200);
    write_u32(&mut bytes, SECTIONS + 40 + 16, 0x1200);
    write_u32(&mut bytes, DATA_RAW + 16, 0x2ff0);
    write_u32(&mut bytes, OPTIONAL + 208, 0x2ff0);
    bytes[0x13f0..0x1410].copy_from_slice(&original[DATA_RAW + 0x60..DATA_RAW + 0x80]);
    let plan = ConsolePePlan::from_bytes(&bytes).unwrap();
    let pages = plan.page_references().unwrap();
    assert_eq!(pages.file_backed_iat, 0x2ff0..0x3010);
    assert_eq!(
        pages.imports.map(|page| (
            page.binding.operation,
            page.span.page_rva,
            page.span.file_backed_rva
        )),
        [
            (ConsoleImport::GetStdHandle, 0x2000, 0x2ff8..0x3000),
            (ConsoleImport::WriteFile, 0x3000, 0x3000..0x3008),
            (ConsoleImport::ExitProcess, 0x2000, 0x2ff0..0x2ff8),
        ],
    );
}

#[test]
fn inspects_exact_slots_without_admitting_the_image_to_the_loader() {
    let bytes = console_image(b"Kernel32.DLL", SUPPORTED);
    let plan = ConsolePePlan::from_bytes(&bytes).unwrap();
    assert!(core::ptr::eq(plan.encoded(), bytes.as_slice()));
    assert_eq!(plan.entry_rva(), 0x1000);
    assert_eq!(plan.image_size(), 0x3000);
    assert_eq!(
        plan.bindings(),
        &[
            ConsoleImportBinding {
                iat_rva: 0x2068,
                operation: ConsoleImport::GetStdHandle
            },
            ConsoleImportBinding {
                iat_rva: 0x2070,
                operation: ConsoleImport::WriteFile
            },
            ConsoleImportBinding {
                iat_rva: 0x2060,
                operation: ConsoleImport::ExitProcess
            },
        ]
    );
    assert_eq!(
        PeImage::parse(&bytes).err(),
        Some(PeError::UnsupportedImports)
    );
    assert_eq!(
        PeImage::parse_with_limit(&bytes, MAX_KERNEL_IMAGE_BYTES).err(),
        Some(PeError::UnsupportedImports)
    );
    assert_eq!(
        PeImage::parse_with_limit(&bytes, MAX_SERVICE_IMAGE_BYTES).err(),
        Some(PeError::UnsupportedImports)
    );
}

#[test]
fn rejects_other_well_formed_named_imports() {
    let alternate_function = console_image(
        b"kernel32.dll",
        [b"ExitProcess", b"GetStdHandle", b"ReadFile"],
    );
    let alternate_module = console_image(b"kernelbase.dll", SUPPORTED);
    assert_eq!(
        ConsolePePlan::from_bytes(&alternate_function).err(),
        Some(ConsolePeError::UnsupportedImport),
    );
    assert_eq!(
        ConsolePePlan::from_bytes(&alternate_module).err(),
        Some(ConsolePeError::UnsupportedImport),
    );
}

#[test]
fn refuses_the_gui_subsystem_for_the_console_profile() {
    let mut bytes = console_image(b"kernel32.dll", SUPPORTED);
    write_u16(&mut bytes, OPTIONAL + 68, 2);
    assert_eq!(
        ConsolePePlan::from_bytes(&bytes).err(),
        Some(ConsolePeError::ImportShape),
    );
}

#[test]
fn refuses_tls_even_with_the_exact_default_named_imports() {
    let mut bytes = [0; 0x800];
    bytes[..0x600].copy_from_slice(&console_image(b"kernel32.dll", SUPPORTED));
    write_u16(&mut bytes, PE + 6, 3);
    write_u32(&mut bytes, OPTIONAL + 8, 0x400);
    write_u32(&mut bytes, OPTIONAL + 56, 0x4000);
    section(&mut bytes, SECTIONS + 80, b".data", 0x3000, 0x600, 0xc000_0040);
    assert!(ConsolePePlan::from_bytes(&bytes).is_ok());

    const TLS_DIRECTORY: usize = OPTIONAL + 112 + 9 * 8;
    const TLS_RAW: usize = DATA_RAW + 0x120;
    const IMAGE_BASE: u64 = 0x1_4000_0000;
    write_u32(&mut bytes, TLS_DIRECTORY, DATA_RVA + 0x120);
    write_u32(&mut bytes, TLS_DIRECTORY + 4, 40);
    write_u64(&mut bytes, TLS_RAW, IMAGE_BASE + 0x3000);
    write_u64(&mut bytes, TLS_RAW + 8, IMAGE_BASE + 0x3008);
    write_u64(&mut bytes, TLS_RAW + 16, IMAGE_BASE + 0x3010);
    // The callback array contains only its existing zero terminator.
    write_u64(&mut bytes, TLS_RAW + 24, IMAGE_BASE + 0x2160);
    let image = PeFileInspection::parse(&bytes, MAX_CONSOLE_PE_BYTES).unwrap();
    assert_eq!(image.data_directories().nth(9), Some((DATA_RVA + 0x120, 40)));
    assert_eq!(
        ConsolePePlan::from_bytes(&bytes).err(),
        Some(ConsolePeError::ImportShape),
    );
}

#[test]
fn refuses_imports_in_an_otherwise_valid_read_write_section() {
    let mut bytes = console_image(b"kernel32.dll", SUPPORTED);
    write_u32(&mut bytes, SECTIONS + 40 + 36, 0xc000_0040);
    assert_eq!(
        ConsolePePlan::from_bytes(&bytes).err(),
        Some(ConsolePeError::Layout(PeError::InvalidSection)),
    );
}

#[test]
fn keeps_relocation_writes_out_of_the_address_table() {
    let mut bytes = console_image(b"kernel32.dll", SUPPORTED);
    const RELOC_RAW: usize = DATA_RAW + 0x120;
    const RELOC_DIRECTORY: usize = OPTIONAL + 112 + 5 * 8;
    write_u32(&mut bytes, RELOC_DIRECTORY, DATA_RVA + 0x120);
    write_u32(&mut bytes, RELOC_DIRECTORY + 4, 12);
    write_u32(&mut bytes, RELOC_RAW, DATA_RVA);
    write_u32(&mut bytes, RELOC_RAW + 4, 12);
    write_u64(&mut bytes, DATA_RAW + 0x160, 0x1_4000_2000);
    write_u16(&mut bytes, RELOC_RAW + 8, 0xa160);
    assert!(ConsolePePlan::from_bytes(&bytes).is_ok());

    // A relocation record targeting the zero IAT terminator is still refused.
    write_u16(&mut bytes, RELOC_RAW + 8, 0xa078);
    assert_eq!(
        ConsolePePlan::from_bytes(&bytes).err(),
        Some(ConsolePeError::ImportShape),
    );
}


#[test]
fn describes_exact_entry_and_disjoint_initial_stack() {
    use mrml_windows_compat::x64::ConsoleGuestBytes;

    let bytes = console_image(b"kernel32.dll", SUPPORTED);
    let plan = ConsolePePlan::from_bytes(&bytes).unwrap();
    let image_base = 0x1_4000_0000;
    let image_end = image_base + 0x3000;
    let mut scratch = [0; 128];
    let view = ConsoleGuestBytes::new(image_end, &mut scratch, None).unwrap();
    let stack = view.initial_entry_stack().unwrap();
    assert_eq!(
        plan.describe_launch(image_base, image_base + 0x1000, image_end + 88, &stack),
        Ok(ConsoleLaunchImage {
            image: image_base..image_end,
            entry: image_base + 0x1000,
            stack: image_end..image_end + 128,
            entry_stack: image_end + 88..image_end + 128,
        })
    );
}

#[test]
fn refuses_inexact_entry_and_stack_addresses() {
    use mrml_windows_compat::x64::ConsoleGuestBytes;

    let bytes = console_image(b"kernel32.dll", SUPPORTED);
    let plan = ConsolePePlan::from_bytes(&bytes).unwrap();
    let image = 0x1_4000_0000;
    let stack_base = 0x7000_0000;
    let mut scratch = [0; 128];
    let view = ConsoleGuestBytes::new(stack_base, &mut scratch, None).unwrap();
    let stack = view.initial_entry_stack().unwrap();
    for (base, entry, rsp, error) in [
        (
            image + 0x1000,
            image + 0x2000,
            stack_base + 88,
            ConsoleLaunchError::ImageRange,
        ),
        (
            1 << 47,
            (1 << 47) + 0x1000,
            stack_base + 88,
            ConsoleLaunchError::ImageRange,
        ),
        (
            u64::MAX & !0xffff,
            0,
            stack_base + 88,
            ConsoleLaunchError::ImageRange,
        ),
        (
            image,
            image + 0x1001,
            stack_base + 88,
            ConsoleLaunchError::EntryAddress,
        ),
        (
            image,
            image + 0x1000,
            stack_base + 80,
            ConsoleLaunchError::StackAddress,
        ),
    ] {
        assert_eq!(plan.describe_launch(base, entry, rsp, &stack), Err(error));
    }

    let view = ConsoleGuestBytes::new(image + 0x2000, &mut scratch, None).unwrap();
    let stack = view.initial_entry_stack().unwrap();
    assert_eq!(
        plan.describe_launch(image, image + 0x1000, image + 0x2000 + 88, &stack),
        Err(ConsoleLaunchError::StackOverlapsImage)
    );

    let base_above_limit = 1 << 47;
    let view = ConsoleGuestBytes::new(base_above_limit, &mut scratch, None).unwrap();
    let stack = view.initial_entry_stack().unwrap();
    assert_eq!(
        plan.describe_launch(image, image + 0x1000, base_above_limit + 88, &stack),
        Err(ConsoleLaunchError::StackAddress)
    );
}


mod console_text;
mod hosted_startup;
mod import_profile;
