//! A disposable signed receiver sees only test bytes supplied through intercepted reads.
use super::signed_probe::{complete_read, halt, prepare};
use super::*;
use mrml_kernel::{
    IsolationAdmissionTable, IsolationMode, IsolationPlacement, IsolationServiceSpec,
    TotalMicrovmClass, VmDeadlineOutcome, prepare_isolation_service_route,
};

#[test]
#[ignore = "requires live KVM, the separately signed firmware probe, and its test root"]
fn signed_guest_checks_manifest_and_both_roles() {
    const RECORD: &[u8] = b"synthetic-v1\ngsp_ga10x.bin\nucodes_ga10x.bin\n";
    let system = KvmSystem::open().expect("device-free KVM admission required");
    let mut admission =
        IsolationAdmissionTable::<1>::new(IsolationMode::TotalMicrovm, 1, 1).unwrap();

    for (case, expected) in [
        ("wrong candidate", *b"MFT!"),
        ("changed release record", *b"MFT!"),
        ("swapped roles", *b"GSP!"),
        ("altered companion", *b"UCD!"),
        ("missing companion", *b"UCD!"),
        ("missing commit", *b"SIZE"),
        ("extra data", *b"SIZE"),
        ("oversize", *b"SIZE"),
        ("disconnected sender", *b"    "),
        ("complete", *b"PAIR"),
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
        let route = pending.commit(&mut admission, digest).unwrap();
        let mut bytes = [0u8; 128];
        let mut cursor = 0;
        let companion = match case {
            "missing companion" => &b""[..],
            "swapped roles" => b"abc",
            "altered companion" => b"124",
            _ => b"123",
        };
        let runtime = if case == "swapped roles" {
            b"123"
        } else {
            b"abc"
        };
        let lengths = [RECORD.len() as u8, 3, companion.len() as u8];
        let commit: &[u8] = match case {
            "missing commit" => b"",
            "extra data" => b"DONE!",
            _ => b"DONE",
        };
        for part in [
            &b"NFW1"[..],
            &0x10deu16.to_le_bytes(),
            &0x2c05u16.to_le_bytes(),
            &0x030000u32.to_le_bytes(),
            &lengths,
            RECORD,
            runtime,
            companion,
            commit,
        ] {
            bytes[cursor..cursor + part.len()].copy_from_slice(part);
            cursor += part.len();
        }
        if case == "wrong candidate" {
            bytes[6] ^= 1;
        }
        if case == "changed release record" {
            bytes[15] ^= 1;
        }
        let length = if case == "oversize" {
            129
        } else {
            cursor as u32
        };
        assert!(route.is_live_in(&admission));
        complete_read(&mut guest, 0x519, length);
        if case == "disconnected sender" {
            // Receiver still asks for data. Tear down this delivery without a receipt.
            assert!(route.is_live_in(&admission));
            assert!(matches!(
                guest.run_with_deadline(0, 1_000_000).unwrap(),
                VmDeadlineOutcome::Exit(VmExit::Io {
                    port: 0x519,
                    size: 4,
                    write: false,
                    ..
                })
            ));
        } else {
            if case != "oversize" {
                for chunk in bytes[..cursor].chunks(4) {
                    let mut word = [0; 4];
                    word[..chunk.len()].copy_from_slice(chunk);
                    assert!(route.is_live_in(&admission));
                    complete_read(&mut guest, 0x519, u32::from_le_bytes(word));
                }
            }
            assert!(route.is_live_in(&admission));
            assert_eq!(
                guest.run_with_deadline(0, 1_000_000).unwrap(),
                VmDeadlineOutcome::Exit(VmExit::Io {
                    port: 0x51a,
                    size: 4,
                    write: true,
                    value: u32::from_le_bytes(expected)
                }),
                "{case}"
            );
            assert!(route.is_live_in(&admission));
            halt(&mut guest);
        }
        drop(guest);
        admission.retire(route.domain()).unwrap();
        assert!(!route.is_live_in(&admission));
    }
}
