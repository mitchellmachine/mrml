//! Read-only selection from an evaluated ACPI PnP inventory.
//!
//! The platform inventory producer must enumerate a complete snapshot and
//! supply decoded _HID, _CID, _STA and current _CRS values. This is not an
//! AML interpreter, a port probe, or authority to touch controller registers.

/// Result of a validated FADT and platform inventory. A clear legacy bit
/// is not a hard veto: the namespace may describe the keyboard explicitly.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ControllerAdvertisement {
    LegacyBitSet,
    LegacyBitClear,
    HardwareReduced,
    Unverified,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct IoRange {
    pub base: u16,
    pub len: u16,
}

/// A normalized device record. IDs are case-insensitively compared.
/// The inventory producer resolves missing _STA to ACPI's default value.
/// It must not emit a record if evaluation failed or unsupported resource
/// descriptors were discarded.
#[derive(Clone, Copy, Debug)]
pub struct PnpDevice<'a> {
    pub hardware_id: &'a [u8; 8],
    pub compatible_ids: &'a [[u8; 8]],
    pub status: u8,
    pub io: &'a [IoRange],
    pub irqs: &'a [u32],
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum KeyboardDiscovery {
    /// The complete namespace exposed one enabled, functioning keyboard at
    /// the canonical i8042 keyboard resources. This does not claim them.
    AcpiPnpKeyboard,
    /// Firmware announced the controller, not a keyboard resource claim.
    ControllerOnly,
    NotAdvertised,
    Unverified,
    ConflictingInventory,
}

const MAX_DEVICES: usize = 256;
const MAX_COMPATIBLE_IDS: usize = 16;
const KEYBOARD_STATUS: u8 = 0x0b; // present | enabled | functioning

fn keyboard_id(id: &[u8; 8]) -> bool {
    id.eq_ignore_ascii_case(b"PNP0303\0") || id.eq_ignore_ascii_case(b"PNP030B\0")
}

/// Classify the keyboard transport; never infer a mouse from a keyboard
/// node. Use no fallback ports when identity, status or resources disagree.
pub fn discover_keyboard(
    firmware: ControllerAdvertisement,
    devices: &[PnpDevice<'_>],
) -> KeyboardDiscovery {
    use KeyboardDiscovery as Result;
    if firmware == ControllerAdvertisement::HardwareReduced {
        return Result::NotAdvertised;
    }
    if devices.len() > MAX_DEVICES {
        return Result::Unverified;
    }
    let mut found = false;
    for device in devices {
        if device.compatible_ids.len() > MAX_COMPATIBLE_IDS {
            return Result::Unverified;
        }
        let legacy = keyboard_id(device.hardware_id);
        let google_ps2 = device.hardware_id.eq_ignore_ascii_case(b"GOOG000A")
            && device.compatible_ids.iter().any(keyboard_id);
        if !(legacy || google_ps2) || device.status & KEYBOARD_STATUS != KEYBOARD_STATUS {
            continue;
        }
        let canonical_io = matches!(
            device.io,
            [
                IoRange { base: 0x60, len: 1 },
                IoRange { base: 0x64, len: 1 }
            ] | [
                IoRange { base: 0x64, len: 1 },
                IoRange { base: 0x60, len: 1 }
            ]
        );
        if found || !canonical_io || device.irqs != [1] {
            return Result::ConflictingInventory;
        }
        found = true;
    }
    if found {
        return Result::AcpiPnpKeyboard;
    }
    match firmware {
        ControllerAdvertisement::LegacyBitSet => Result::ControllerOnly,
        ControllerAdvertisement::LegacyBitClear => Result::NotAdvertised,
        ControllerAdvertisement::Unverified => Result::Unverified,
        ControllerAdvertisement::HardwareReduced => Result::NotAdvertised,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ControllerAdvertisement as Firmware;
    use KeyboardDiscovery as Result;

    const KBD: PnpDevice<'static> = PnpDevice {
        hardware_id: b"GOOG000A",
        compatible_ids: &[*b"PNP0303\0", *b"pnp030b\0"],
        status: 0x0f,
        io: &[
            IoRange { base: 0x60, len: 1 },
            IoRange { base: 0x64, len: 1 },
        ],
        irqs: &[1],
    };

    #[test]
    fn explicit_chromebook_resources_do_not_need_the_fadt_bit() {
        assert_eq!(
            discover_keyboard(Firmware::LegacyBitClear, &[KBD]),
            Result::AcpiPnpKeyboard
        );
        let legacy = PnpDevice {
            hardware_id: b"PNP0303\0",
            compatible_ids: &[],
            ..KBD
        };
        assert_eq!(
            discover_keyboard(Firmware::LegacyBitSet, &[legacy]),
            Result::AcpiPnpKeyboard
        );
    }

    #[test]
    fn names_and_controller_flags_alone_do_not_claim_a_keyboard() {
        let vendor_only = PnpDevice {
            compatible_ids: &[],
            ..KBD
        };
        let other_transport = PnpDevice {
            hardware_id: b"GOOG0007",
            ..KBD
        };
        let disabled = PnpDevice {
            status: 0x09,
            ..KBD
        };
        assert_eq!(
            discover_keyboard(
                Firmware::LegacyBitClear,
                &[vendor_only, other_transport, disabled]
            ),
            Result::NotAdvertised
        );
        assert_eq!(
            discover_keyboard(Firmware::LegacyBitSet, &[]),
            Result::ControllerOnly
        );
        assert_eq!(
            discover_keyboard(Firmware::HardwareReduced, &[KBD]),
            Result::NotAdvertised
        );
    }

    #[test]
    fn duplicate_wrong_or_unsupported_resources_are_not_a_port_fallback() {
        assert_eq!(
            discover_keyboard(Firmware::LegacyBitSet, &[KBD, KBD]),
            Result::ConflictingInventory
        );
        for wrong in [
            PnpDevice { irqs: &[12], ..KBD },
            PnpDevice {
                irqs: &[1, 12],
                ..KBD
            },
            PnpDevice {
                io: &[IoRange { base: 0x60, len: 5 }],
                ..KBD
            },
        ] {
            assert_eq!(
                discover_keyboard(Firmware::LegacyBitSet, &[wrong]),
                Result::ConflictingInventory
            );
        }
        assert_eq!(
            discover_keyboard(Firmware::LegacyBitSet, &[KBD; MAX_DEVICES + 1]),
            Result::Unverified
        );
    }
}
