//! Full-sized synthetic inputs copied only into a parked signed guest's private data.
use super::signed_probe::{IMAGE_PHYSICAL, IMAGE_VIRTUAL, complete_read, halt, prepare};
use super::*;
use mrml_kernel::{
    IoReadCompleter, IsolationAdmissionTable, IsolationMode, IsolationPlacement,
    IsolationServiceSpec, TotalMicrovmClass, VmDeadlineOutcome, prepare_isolation_service_route,
};

const WINDOW: usize = 16 * 1024;
const RECORD: &[u8] = b"synthetic-stream-v1\ngsp_ga10x.bin\nucodes_ga10x.bin\n";

// Resolve the destination from the authenticated PE, independently of guest I/O.
// This diagnostic installs no extra pages. Only one private RW/NX section
// with the fixture initializer can qualify. Every translated page must agree.
fn window(guest: &PreparedKvmGuest<8>, identity: [u8; 64]) -> u64 {
    let path = mrml_runtime::environment_variable("MRML_NVIDIA_RECEIVER_PE").unwrap();
    let bytes = mrml_runtime::read_file_bounded(&path, 1024 * 1024).unwrap();
    assert_eq!(Sha3_512::digest(&bytes), identity);
    let image = mrml_kernel::PeImage::parse(&bytes).unwrap();
    let mut result = None;
    for i in 0..image.section_count() {
        let section = image.section(i).unwrap();
        if section.virtual_size() as usize != WINDOW
            || !section.readable()
            || !section.writable()
            || section.executable()
        {
            continue;
        }
        let data = image.section_data(section).unwrap();
        if data.len() != WINDOW || !data.iter().all(|byte| *byte == 0xa7) {
            continue;
        }
        let rva = u64::from(section.virtual_address());
        assert!(rva.is_multiple_of(PAGE_SIZE));
        for offset in (0..WINDOW).step_by(PAGE_SIZE as usize) {
            let address = IMAGE_VIRTUAL + rva + offset as u64;
            let walk = guest.page_walk(address).unwrap();
            assert_eq!(
                walk.physical_address(address),
                Some(IMAGE_PHYSICAL + rva + offset as u64)
            );
            let leaf = walk.entries()[3];
            assert_ne!(leaf & (1 << 63), 0);
            assert_ne!(leaf & 2, 0);
        }
        assert!(result.replace(IMAGE_PHYSICAL + rva).is_none());
    }
    result.expect("unique signed private input window")
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Case {
    WrongManifest,
    Oversize,
    Short,
    WrongRole,
    Disconnect,
    RepeatedRuntimeChunk,
    WrongDigest,
    Extra,
    Complete,
}

#[test]
#[ignore = "requires KVM, the signed synthetic receiver and its separately supplied test root"]
fn full_size_streams_are_bounded_and_die_with_the_guest() {
    let system = KvmSystem::open().expect("KVM admission required");
    let mut admission =
        IsolationAdmissionTable::<1>::new(IsolationMode::TotalMicrovm, 1, 1).unwrap();
    let mut retired: Option<mrml_kernel::RoutedIsolationService<[u8; 64]>> = None;
    for (case, expected) in [
        (Case::WrongManifest, *b"MFT!"),
        (Case::Oversize, *b"GSP!"),
        (Case::Short, *b"GSP!"),
        (Case::WrongRole, *b"GSP!"),
        (Case::Disconnect, [0; 4]),
        (Case::RepeatedRuntimeChunk, *b"GSP!"),
        (Case::WrongDigest, *b"UCD!"),
        (Case::Extra, *b"SIZE"),
        (Case::Complete, *b"PAIR"),
    ] {
        let spec = IsolationServiceSpec::new(
            ObjectId(0xd51),
            ObjectId(0xd52),
            1,
            1,
            1,
            1,
            TotalMicrovmClass::MicrovmEligible,
            IsolationPlacement::Microvm,
        )
        .unwrap();
        let pending = prepare_isolation_service_route(&mut admission, spec).unwrap();
        let (mut guest, digest) = prepare(
            &system,
            "MRML_NVIDIA_RECEIVER_PE",
            "MRML_NVIDIA_RECEIVER_PROFILE",
            "receiver.signed",
            "receiver.public",
        );
        let destination = window(&guest, digest);
        let route = pending.commit(&mut admission, digest).unwrap();
        if let Some(previous) = retired.take() {
            assert!(!previous.is_live_in(&admission));
        }
        let input = |guest: &mut PreparedKvmGuest<8>, value| {
            assert!(route.is_live_in(&admission));
            complete_read(guest, 0x519, value);
        };
        input(&mut guest, u32::from_le_bytes(*b"STR1"));
        let mut header = [0u8; 8 + RECORD.len()];
        header[..8].copy_from_slice(&[0xde, 0x10, 0x05, 0x2c, 0, 0, 3, 0]);
        header[8..].copy_from_slice(RECORD);
        if case == Case::WrongManifest {
            header[8] ^= 1;
        }
        input(&mut guest, header.len() as u32);
        for part in header.chunks(4) {
            let mut word = [0; 4];
            word[..part.len()].copy_from_slice(part);
            input(&mut guest, u32::from_le_bytes(word));
        }
        if case != Case::WrongManifest {
            let mut block = [0u8; WINDOW];
            'members: for (role, size, seed) in [(1, 18_278_552, 17), (2, 56_128_512, 83)] {
                for (index, offset) in (0..size).step_by(WINDOW).enumerate() {
                    let len = (size - offset).min(WINDOW);
                    assert!(route.is_live_in(&admission));
                    let exit = guest.run_with_deadline(0, 1_000_000).unwrap();
                    assert!(
                        matches!(
                            exit,
                            VmDeadlineOutcome::Exit(VmExit::Io {
                                port: 0x519,
                                size: 4,
                                write: false,
                                ..
                            })
                        ),
                        "{case:?} {exit:?}"
                    );
                    if case == Case::Disconnect && index == 1 {
                        break 'members;
                    }
                    let length_word = match case {
                        Case::Oversize => (role << 24) | (WINDOW as u32 + 1),
                        Case::Short => (role << 24) | (len as u32 - 1),
                        Case::WrongRole => (2 << 24) | len as u32,
                        _ => (role << 24) | len as u32,
                    };
                    let source_index =
                        if case == Case::RepeatedRuntimeChunk && role == 1 && index == 1 {
                            0
                        } else {
                            index
                        };
                    block[..len].fill(((seed + source_index) % 251) as u8);
                    if case == Case::WrongDigest && role == 2 && offset + len == size {
                        block[len - 1] ^= 1;
                    }
                    guest.write_guest(destination, &block[..len]).unwrap();
                    guest.complete_io_read(0, 0x519, 4, length_word).unwrap();
                    if case == Case::RepeatedRuntimeChunk && offset + len == size {
                        break 'members;
                    }
                    if matches!(case, Case::Oversize | Case::Short | Case::WrongRole) {
                        break 'members;
                    }
                }
            }
            if matches!(case, Case::Complete | Case::Extra) {
                input(
                    &mut guest,
                    if case == Case::Complete {
                        u32::from_le_bytes(*b"DONE")
                    } else {
                        1
                    },
                );
            }
        }
        if case != Case::Disconnect {
            assert!(route.is_live_in(&admission));
            assert_eq!(
                guest.run_with_deadline(0, 1_000_000).unwrap(),
                VmDeadlineOutcome::Exit(VmExit::Io {
                    port: 0x51a,
                    size: 4,
                    write: true,
                    value: u32::from_le_bytes(expected)
                }),
                "{case:?}"
            );
            assert!(route.is_live_in(&admission));
            halt(&mut guest);
        }
        drop(guest);
        admission.retire(route.domain()).unwrap();
        assert!(!route.is_live_in(&admission));
        retired = Some(route);
    }
}
