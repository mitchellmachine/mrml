//! Hosted driver-service boundary: one bounded channel and one receiver per handoff.
//! Messages own their storage. The receiver sees no paths, device handles or loader.
use super::super::{GA10X_MICROCODE, GA10X_RUNTIME, Member, invalid, provenance};
use super::FirmwareInput;
use std::io;
use std::sync::mpsc::{self, Receiver};

use crate::sha256::Sha256;
#[path = "../../../services/graphics/src/firmware_validation.rs"]
mod validation;
use validation::{DESKTOP_5070_TI, valid_image, valid_manifest};

enum Message {
    Manifest {
        target: (u16, u16, u32),
        record: Vec<u8>,
    },
    Runtime(Vec<u8>),
    Microcode(Vec<u8>),
    Commit,
}

// Acknowledges this delivery only. It carries no capability or device state.
#[derive(Debug, PartialEq, Eq)]
pub(super) struct Receipt {
    pub runtime_bytes: usize,
    pub microcode_bytes: usize,
}

pub(super) fn deliver(input: FirmwareInput) -> io::Result<Receipt> {
    let messages = [
        Message::Manifest {
            target: DESKTOP_5070_TI,
            record: input.manifest,
        },
        Message::Runtime(input.runtime),
        Message::Microcode(input.microcode),
        Message::Commit,
    ];
    exchange(
        messages,
        provenance().as_bytes(),
        &GA10X_RUNTIME,
        &GA10X_MICROCODE,
    )
}

// Expected values are configured at the receiving end independently of the
// delivered manifest. Only this hosted test transport uses Rust enum messages.
fn exchange(
    messages: impl IntoIterator<Item = Message>,
    expected_record: &[u8],
    runtime: &Member,
    microcode: &Member,
) -> io::Result<Receipt> {
    let (tx, rx) = mpsc::sync_channel(1);
    std::thread::scope(|scope| {
        let worker = std::thread::Builder::new()
            .name("synthetic-display-input".into())
            .spawn_scoped(scope, move || {
                receive(rx, expected_record, runtime, microcode)
            })?;
        for message in messages {
            if tx.send(message).is_err() {
                break; // receiver retains the specific rejection reason
            }
        }
        drop(tx);
        worker
            .join()
            .map_err(|_| io::Error::other("synthetic firmware receiver stopped"))?
    })
}

fn receive(
    rx: Receiver<Message>,
    expected_record: &[u8],
    runtime: &Member,
    microcode: &Member,
) -> io::Result<Receipt> {
    match rx.recv() {
        Ok(Message::Manifest { target, record })
            if valid_manifest(target, &record, expected_record) => {}
        _ => return Err(invalid("handoff: missing or mismatched target manifest")),
    }
    let Ok(Message::Runtime(image)) = rx.recv() else {
        return Err(invalid("handoff: expected runtime image"));
    };
    verify_image(&image, runtime)?;
    let Ok(Message::Microcode(companion)) = rx.recv() else {
        return Err(invalid("handoff: expected microcode companion"));
    };
    verify_image(&companion, microcode)?;
    if !matches!(rx.recv(), Ok(Message::Commit)) || rx.recv().is_ok() {
        return Err(invalid("handoff: incomplete or trailing delivery"));
    }
    Ok(Receipt {
        runtime_bytes: image.len(),
        microcode_bytes: companion.len(),
    })
}

fn verify_image(bytes: &[u8], member: &Member) -> io::Result<()> {
    if !valid_image(bytes, member.size, member.sha256) {
        return Err(invalid(&format!(
            "handoff: {} differs from receiver pin",
            member.output
        )));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    const RECORD: &[u8] = b"synthetic release manifest";
    const RUNTIME: Member = Member {
        size: 3,
        sha256: "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
        ..GA10X_RUNTIME
    };
    const MICROCODE: Member = Member {
        size: 3,
        sha256: "a665a45920422f9d417e4867efdc4fb8a04a1f3fff1fa07e998e86f7f7a27ae3",
        ..GA10X_MICROCODE
    };
    fn batch() -> Vec<Message> {
        vec![
            Message::Manifest {
                target: DESKTOP_5070_TI,
                record: RECORD.into(),
            },
            Message::Runtime(b"abc".to_vec()),
            Message::Microcode(b"123".to_vec()),
            Message::Commit,
        ]
    }
    fn run(messages: Vec<Message>) -> io::Result<Receipt> {
        exchange(messages, RECORD, &RUNTIME, &MICROCODE)
    }

    #[test]
    fn acknowledged_counts_follow_the_verified_image_roles() {
        let companion = Member {
            size: 4,
            sha256: "03ac674216f3e15c761ee1a5e255f067953623c8b388b4459e13f978d7c846f4",
            ..MICROCODE
        };
        let messages = [
            Message::Manifest {
                target: DESKTOP_5070_TI,
                record: RECORD.to_vec(),
            },
            Message::Runtime(b"abc".to_vec()),
            Message::Microcode(b"1234".to_vec()),
            Message::Commit,
        ];
        let receipt = exchange(messages, RECORD, &RUNTIME, &companion).unwrap();
        assert_eq!(receipt.runtime_bytes, 3);
        assert_eq!(receipt.microcode_bytes, 4);
    }

    #[test]
    fn receiver_rechecks_target_manifest_and_each_image() {
        for replacement in [
            Message::Manifest {
                target: (0x10de, 0x2c05, 0x040300),
                record: RECORD.into(),
            },
            Message::Manifest {
                target: DESKTOP_5070_TI,
                record: b"different release".to_vec(),
            },
        ] {
            let mut messages = batch();
            messages[0] = replacement;
            assert!(run(messages).unwrap_err().to_string().contains("manifest"));
        }
        for (index, replacement, name) in [
            (1, Message::Runtime(b"123".to_vec()), "gsp_ga10x.bin"),
            (2, Message::Microcode(b"124".to_vec()), "ucodes_ga10x.bin"),
            (2, Message::Microcode(Vec::new()), "ucodes_ga10x.bin"),
        ] {
            let mut messages = batch();
            messages[index] = replacement;
            assert!(run(messages).unwrap_err().to_string().contains(name));
        }
    }

    #[test]
    fn partial_or_reordered_delivery_has_no_receipt_and_new_handoff_is_clean() {
        for index in 0..4 {
            let mut messages = batch();
            messages.remove(index);
            assert!(run(messages).is_err());
        }
        let mut swapped = batch();
        swapped.swap(1, 2);
        assert!(run(swapped).is_err());
        let mut duplicate = batch();
        duplicate.insert(2, Message::Runtime(b"abc".to_vec()));
        assert!(run(duplicate).is_err());
        let mut trailing = batch();
        trailing.push(Message::Commit);
        assert!(run(trailing).is_err());
        assert_eq!(
            run(batch()).unwrap(),
            Receipt {
                runtime_bytes: 3,
                microcode_bytes: 3
            }
        );
    }
}
