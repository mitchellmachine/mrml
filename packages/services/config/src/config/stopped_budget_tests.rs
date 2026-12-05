//! Device-free accounting and relocation checks for the retained public fixture.
use super::{PAGE_SIZE, PeImage, STOPPED_SLOT_BASES, SUPERVISOR_REGION_PAGES, SignedArtifact, stopped_slot_ranges};
use core::ops::Range;

const RELAY_DIGEST: [u8; 64] = [
    0x39, 0x66, 0xde, 0x89, 0x88, 0xb7, 0x9c, 0x2e, 0x25, 0x4e, 0xbb, 0x8a, 0xf6, 0xd7, 0x5f, 0x80,
    0x91, 0x7a, 0x3e, 0x9a, 0xda, 0xc4, 0x35, 0xb5, 0x19, 0x9c, 0xc7, 0x5b, 0xab, 0xa0, 0x98, 0x4e,
    0x2b, 0xc2, 0xce, 0x06, 0xcc, 0xb2, 0xbc, 0x52, 0x1b, 0x2c, 0xa0, 0x10, 0xa4, 0x59, 0xe8, 0x79,
    0xb9, 0x8f, 0x6f, 0xf3, 0xb4, 0xef, 0xc2, 0x6d, 0x4c, 0x7b, 0xf9, 0xb3, 0x83, 0x4c, 0x7e, 0x5b,
];
const IMAGE_BASE: u64 = 0x1_4000_0000;
const GUARDS_AND_STACK: Range<u64> = 0x1_4000_8000..0x1_4000_b000;
const IMAGE_GPA: Range<u64> = 0x200_0000..0x200_2000;
const STACK_GPA: Range<u64> = 0x200_2000..0x200_3000;
const TABLE_GPA: Range<u64> = 0x200_3000..0x200_7000;

#[test]
#[ignore = "requires the pinned public relay envelope and parked supervisor PE"]
fn frozen_ping_relay_fresh_root_mapping_floor() {
    extern crate std;
    use mrml_kernel::arch::x86_64::PrivilegeStackLayout;
    use std::io::Read;

    let directory = std::env::var_os("MRML_STOPPED_SIGNED_RELAY").unwrap();
    let mut file = std::fs::File::open(std::path::Path::new(&directory).join("relay.signed")).unwrap();
    let mut envelope = [0; 99_440];
    file.read_exact(&mut envelope).unwrap();
    assert_eq!(file.read(&mut [0]).unwrap(), 0);
    assert_eq!(mrml_crypto::Sha256::digest(&envelope), [
        0x45, 0x80, 0xfc, 0xaf, 0x3b, 0x7c, 0x2f, 0xe6, 0x7d, 0x49, 0xad, 0x00, 0x53, 0x4d, 0xe1, 0x62,
        0x48, 0x01, 0x3a, 0xd1, 0x41, 0x8c, 0x68, 0xec, 0xae, 0x8d, 0x9c, 0x0e, 0x00, 0x4f, 0xa8, 0x50,
    ]);
    let relay = SignedArtifact::decode(&envelope).unwrap();
    let bytes = relay.payload();
    let pe = PeImage::parse_with_limit(bytes, 64 * 1024).unwrap();
    assert_eq!(mrml_crypto::Sha3_512::digest(bytes), RELAY_DIGEST);
    assert_eq!(pe.image_base(), IMAGE_BASE);
    assert_eq!(pe.entry_rva(), 0x10a0);
    assert!(pe.has_file_backed_rx_entry().unwrap());

    let privilege = PrivilegeStackLayout::new(STOPPED_SLOT_BASES[4], 64).unwrap();
    let entry = privilege.entry_base().unwrap();
    let double_fault = privilege.double_fault_base().unwrap();
    let image_end = pe.image_base() + u64::from(pe.image_size());
    let stack = GUARDS_AND_STACK.start + PAGE_SIZE;
    let supervisor_bytes = pinned_parked_supervisor_bytes();
    let supervisor = PeImage::parse_with_limit(&supervisor_bytes, 64 * 1024).unwrap();
    assert_eq!(supervisor.entry_rva(), 0x1830);
    assert!(supervisor.has_file_backed_rx_entry().unwrap());
    // The retained build links at the relay's base and overlaps its image.
    // Account for the proposed upper-half placement without relocating it.
    assert_eq!(supervisor.image_base(), pe.image_base());
    let supervisor_base = 0xffff_8000_0000_0000;
    let ranges = [
        pe.image_base()..image_end,
        stack..stack + PAGE_SIZE,
        entry..entry + privilege.entry_pages() * PAGE_SIZE,
        double_fault..double_fault + privilege.double_fault_pages() * PAGE_SIZE,
        supervisor_base..supervisor_base + u64::from(supervisor.image_size()),
    ];
    let prefix = |address: u64| (address >> 21) & ((1 << 27) - 1);
    let pt = ranges.each_ref().map(|range| {
        assert_eq!(prefix(range.start), prefix(range.end - 1));
        prefix(range.start)
    });
    assert_eq!(pt, [5 << 9, 5 << 9, 8, 8, 256 << 18]);
    // Each distinct prefix owns one table at that depth. The PML4 is shared
    // within this root only. Unmapped guards contribute no leaf or data frame.
    let table_pages = 1 + [0, 9, 18].into_iter().map(|shift| {
        let prefixes = pt.map(|entry| entry >> shift);
        prefixes.iter().enumerate()
            .filter(|(i, entry)| !prefixes[..*i].contains(entry))
            .count() as u64
    }).sum::<u64>();
    assert_eq!(table_pages, 9);
    let private_pages = table_pages + u64::from(pe.image_size()) / PAGE_SIZE + 1;
    assert_eq!(private_pages, 12);
    // A synthetic relay-only offer exercises arithmetic, never fixture policy.
    assert_eq!(12u64.checked_sub(private_pages), Some(0));
    assert_eq!(11u64.checked_sub(private_pages), None);
}

fn pinned_parked_supervisor_bytes() -> [u8; 12_800] {
    extern crate std;
    use std::io::Read;
    let supervisor_path = std::env::var_os("MRML_STOPPED_PARKED_SUPERVISOR").unwrap();
    let mut file = std::fs::File::open(supervisor_path).unwrap();
    let mut supervisor_bytes = [0; 12_800];
    file.read_exact(&mut supervisor_bytes).unwrap();
    assert_eq!(file.read(&mut [0]).unwrap(), 0);
    assert_eq!(mrml_crypto::Sha256::digest(&supervisor_bytes), [
        0x65, 0x1f, 0x35, 0xb5, 0x6c, 0xa0, 0xf3, 0xbd, 0xd5, 0x87, 0x6b, 0x10, 0x50, 0x99, 0xc2, 0x3f,
        0x5f, 0x03, 0x66, 0x75, 0xb3, 0x03, 0x71, 0xf4, 0xd1, 0xa3, 0xe3, 0x6a, 0x83, 0xb9, 0x7a, 0xe1,
    ]);
    supervisor_bytes
}

#[test]
#[ignore = "requires the pinned parked supervisor PE"]
fn frozen_parked_supervisor_materializes_in_upper_half() {
    use mrml_kernel::{PeError, arch::x86_64::VirtAddr};

    const UPPER_BASE: u64 = 0xffff_8000_0000_0000;
    let bytes = pinned_parked_supervisor_bytes();
    let pe = PeImage::parse_with_limit(&bytes, 64 * 1024).unwrap();
    assert!(pe.has_base_relocations());
    assert!(pe.has_file_backed_rx_entry().unwrap());
    assert!(UPPER_BASE.is_multiple_of(PAGE_SIZE));
    let end = UPPER_BASE.checked_add(u64::from(pe.image_size())).unwrap();
    assert!(VirtAddr::new(UPPER_BASE).is_ok() && VirtAddr::new(end - PAGE_SIZE).is_ok());
    assert!(GUARDS_AND_STACK.end <= UPPER_BASE);

    let mut image = [0; 0x6000];
    pe.materialize(&mut image).unwrap();
    // First DIR64 fixup of the pinned PE, verified at RVA 0x2000.
    let pointer = |image: &[u8]| u64::from_le_bytes(image[0x2000..0x2008].try_into().unwrap());
    let relative = pointer(&image).checked_sub(pe.image_base()).unwrap();
    assert!(relative < u64::from(pe.image_size()));
    assert_eq!(pe.materialize_at(&mut image, UPPER_BASE), Ok(UPPER_BASE + 0x1830));
    assert_eq!(pointer(&image), UPPER_BASE.checked_add(relative).unwrap());
    assert_eq!(pe.materialize_at(&mut image, UPPER_BASE + 1), Err(PeError::InvalidDestination));
    assert_eq!(pe.materialize_at(&mut image, u64::MAX & !(PAGE_SIZE - 1)), Err(PeError::InvalidDestination));

    // Only the inert copies change. These offsets are pinned by the envelope
    // digest and the PE's relocation directory layout.
    let mut missing = bytes;
    missing[0x128..0x130].fill(0);
    let pe = PeImage::parse_with_limit(&missing, 64 * 1024).unwrap();
    assert_eq!(pe.materialize_at(&mut image, UPPER_BASE), Err(PeError::RelocationsRequired));
    let mut malformed = bytes;
    malformed[0x12c..0x130].fill(0);
    assert!(matches!(
        PeImage::parse_with_limit(&malformed, 64 * 1024),
        Err(PeError::InvalidRelocations)
    ));
}

#[test]
#[ignore = "requires the pinned public Ping/Pong envelopes and parked supervisor PE"]
fn frozen_pair_budget_separates_backing_tables_queue_and_slots() {
    extern crate std;
    use std::io::Read;

    let input = std::env::var_os("MRML_STOPPED_PING_PONG_FIXTURE").unwrap();
    for (name, digest, queue) in [
        ("ping.signed", [0x0c, 0x68, 0x09, 0x3f, 0xda, 0x36, 0xda, 0x92, 0x87, 0x24, 0xd8, 0x0e, 0xb7, 0xf5, 0x50, 0x41, 0x21, 0x7d, 0xe8, 0x6e, 0xda, 0xf0, 0xd4, 0xb9, 0xc2, 0xcf, 0x7d, 0x86, 0x57, 0x6c, 0x46, 0x80], 0x1_4000_3000u64),
        ("pong.signed", [0xf0, 0xc4, 0x9b, 0x36, 0x39, 0xfc, 0xf6, 0x1d, 0x84, 0x4a, 0xb7, 0x76, 0x08, 0x5c, 0x53, 0xc6, 0x79, 0xd5, 0xb4, 0xe0, 0x45, 0xed, 0x4b, 0x74, 0x34, 0x4c, 0x5e, 0xe3, 0xad, 0x96, 0xac, 0x4b], 0x1_4000_4000),
    ] {
        let mut file = std::fs::File::open(std::path::Path::new(&input).join(name)).unwrap();
        let mut encoded = [0; 100_464];
        file.read_exact(&mut encoded).unwrap();
        assert_eq!(file.read(&mut [0]).unwrap(), 0);
        assert_eq!(mrml_crypto::Sha256::digest(&encoded), digest);
        let signed = SignedArtifact::decode(&encoded).unwrap();
        let pe = PeImage::parse_with_limit(signed.payload(), 64 * 1024).unwrap();
        assert_eq!((pe.image_base(), u64::from(pe.image_size()) / PAGE_SIZE), (IMAGE_BASE, 3));
        assert!(pe.image_base() + u64::from(pe.image_size()) <= queue);
        // Queue, guard, stack and guard fit the same branch as the workload.
        assert_eq!(pe.image_base() >> 21, (queue + 4 * PAGE_SIZE - 1) >> 21);
    }

    let bytes = pinned_parked_supervisor_bytes();
    let pe = PeImage::parse_with_limit(&bytes, 64 * 1024).unwrap();
    assert_eq!(u64::from(pe.image_size()) / PAGE_SIZE, 6);
    let mut writable = [false; 6];
    for i in 0..pe.load_region_count() {
        let region = pe.load_region(i).unwrap();
        let first = region.virtual_address() as usize / PAGE_SIZE as usize;
        writable[first..first + region.pages() as usize].fill(region.writable());
    }
    assert_eq!(writable, [false, false, false, true, true, false]);
    let image_slots = 1 + writable.windows(2).filter(|pair| pair[0] != pair[1]).count();
    assert!(stopped_slot_ranges(3, 3 * PAGE_SIZE as u32, 100, &STOPPED_SLOT_BASES).is_some());
    assert!(stopped_slot_ranges(3, pe.image_size(), 103, &STOPPED_SLOT_BASES).is_none());
    assert_eq!((TABLE_GPA.end - TABLE_GPA.start) / PAGE_SIZE, 4);
    // Project only the disputed sub-layout in a dry Ping VM. Run lengths
    // come from the pinned PE permissions and the fresh-root prefix check.
    // Counts supplied here are scratch availability, not launcher limits.
    let [tables, _, record, stacks] = SUPERVISOR_REGION_PAGES;
    let [workload_gpa, tables_gpa, supervisor_gpa, record_gpa, stacks_gpa] = STOPPED_SLOT_BASES;
    let relay_tables = 9;
    let project = |supervisor_backing, relay_table_backing, available_slots| {
        if supervisor_backing < tables + 6 + record + stacks
            || relay_table_backing < relay_tables
            || available_slots < 7 + 3
        {
            return None;
        }
        let extents = [
            (workload_gpa, 3),
            (tables_gpa, tables),
            (supervisor_gpa, 3),
            (supervisor_gpa + 3 * PAGE_SIZE, 2),
            (supervisor_gpa + 5 * PAGE_SIZE, 1),
            (record_gpa, record),
            (stacks_gpa, stacks),
            (IMAGE_GPA.start, 2),
            (STACK_GPA.start, 1),
            (TABLE_GPA.start, relay_tables),
        ].map(|(base, pages)| base..base + pages * PAGE_SIZE);
        extents.windows(2).all(|pair| pair[0].end <= pair[1].start).then_some(extents)
    };
    let extents = project(103, 9, 10).expect("exact disputed extents fit dry backing");
    assert_eq!(extents[9], 0x200_3000..0x200_c000);
    assert_eq!(extents[7], IMAGE_GPA);
    assert_eq!(extents[8], STACK_GPA);
    // Each shortage independently refuses the projection. The legacy
    // allocations are exercised explicitly even with the other inputs ready.
    assert!(project(100, 9, 10).is_none());
    assert!(project(103, 4, 10).is_none());
    assert!(project(102, 9, 10).is_none());
    assert!(project(103, 8, 10).is_none());
    assert!(project(103, 9, 9).is_none());


    // Two independent workload roots and one relay root use the same three
    // branch shape as the pinned fresh-root test. Queue aliases add no tables.
    let private_tables = 2 * 32 + 3 * 9;
    let private_backing = 2 * (6 + 1 + 64 + 6 + 1 + 7) + 3;
    let shared_queue = 1;
    assert_eq!((private_backing, private_tables, shared_queue), (173, 91, 1));
    assert_eq!(private_backing + private_tables + shared_queue, 265);

    // One slot per separately backed stack and table run and one queue slot
    // per VM. The dispatcher has no independently selected slot in this model.
    let pong_slots = 4 + image_slots + 3;
    let ping_slots = pong_slots + 3;
    assert_eq!((ping_slots, pong_slots), (13, 10));
}

#[test]
fn resident_dispatch_accounting_distinguishes_packed_state_and_separate_charges() {
    use core::alloc::Layout;
    use mrml_kernel::{
        AccountedServiceSupervisor, AccountedTaskRuntime, Endpoint,
        MicrovmInterfaceQueueConsumer, MicrovmInterfaceQueueProvider,
    };

    let packed_pages = |runtime: Layout, queue: Layout| {
        let (layout, _) = runtime.extend(Layout::new::<Endpoint>()).unwrap();
        let (layout, _) = layout.extend(queue).unwrap();
        (layout.pad_to_align().size() as u64).div_ceil(PAGE_SIZE)
    };
    let queue_roles = [
        Layout::new::<MicrovmInterfaceQueueConsumer>(),
        Layout::new::<MicrovmInterfaceQueueProvider>(),
    ];
    let fixture_runtime = AccountedTaskRuntime::<2, 1>::required_pages().unwrap();
    assert_eq!(fixture_runtime, 7);
    for queue in queue_roles {
        assert_eq!(packed_pages(Layout::new::<AccountedTaskRuntime<2, 1>>(), queue), fixture_runtime);
    }

    let component_runtime = AccountedTaskRuntime::<3, 9>::required_pages().unwrap();
    let component_supervisor = AccountedServiceSupervisor::<3>::required_pages().unwrap();
    assert_eq!(component_runtime, 10);
    assert!(component_supervisor > 0);
    for queue in queue_roles {
        assert_eq!(packed_pages(Layout::new::<AccountedTaskRuntime<3, 9>>(), queue), component_runtime);
    }
    // Component boot charges this object independently. Spare bytes inside a
    // runtime's page rounding do not cancel a separate ledger charge.
    assert!(component_runtime + component_supervisor > component_runtime);
}
