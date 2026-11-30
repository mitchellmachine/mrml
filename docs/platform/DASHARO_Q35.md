# Dasharo Q35 firmware development

Use the official Dasharo coreboot + UEFI Q35 image for disposable firmware
compatibility development. This smoke lane checks whether the ordinary MRML
loader reaches and enforces its initial Secure Boot policy on a fresh ROM.

| Input | Pin |
|---|---|
| [Dasharo release asset](https://github.com/Dasharo/coreboot/releases/tag/qemu_q35_v0.2.1) | qemu_q35.rom, exactly 8,388,608 bytes |
| GitHub release asset SHA-256 | 87d7ac7178d9001556ebed75e4cbd94395c3e34366aea0b98044b8cb9d1de1cc |
| [Dasharo coreboot source](https://github.com/Dasharo/coreboot/tree/b8e6b3ebfe33d08b33ac9a2ff4b9ff52ecaaa59b) | b8e6b3ebfe33d08b33ac9a2ff4b9ff52ecaaa59b |
| [Release SBOM](https://docs.dasharo.com/variants/qemu_q35/releases/) | Dasharo EDK II e8cd1856, iPXE 63ed3e35 |

Run with an ordinary disposable MRML disk image containing the normal loader.

```text
mrml usb test-dasharo-q35-smoke IMAGE.img qemu_q35.rom qemu-system-x86_64
```

The runner checks the exact ROM digest, copies the verified bytes into a
disposable writable pflash, and presents the input disk via a temporary QEMU
snapshot on SATA. Dasharo uses a combined flash image with SMMSTORE, so no
OVMF variable file is used for this lane. The archived normal release-8 image
(SHA-256 9ad4159c2d23914cbfaedf88d8ace096b731a534847ca2c3433ece8a198a78d4)
reached the normal loader on SATA in QEMU 8aa3f7865d29f2b3eee7dad03c9a369aeccec90d
with TCG. The stock flash had no MRML enrollment, and the loader reported its
Secure Boot policy refusal. An initial xHCI attempt did not reach the loader.
The smoke result covers loader execution and refusal only.

## Strict firmware gates

Dasharo documents a PCR/event-log mismatch in Q35 v0.2.1 and says the ROM displays
v0.2.1-rc1. Treat measured-boot compatibility as blocked for this release until a
pinned firmware reproduces the PCRs from the event log, including normal-boot
positive and mismatch refusal controls. The smoke command has no virtual TPM
and does not measure, enroll, or authenticate a release.

Keep stock OVMF CI controls and the historical opt-in OVMF ECAM/VT-d comparison
fixture. Switching strict defaults also requires a normal owner-enrolled signed
boot with authenticated variable persistence and rejection controls, measured
boot and rollback checks, complete live DMA isolation and memory ownership,
SMM isolation through handoff, and real supervisor/service startup. Existing
controls remain applicable until equivalent results exist for each gate.

## MSI PRO Z690-A WIFI

Dasharo publishes separate board variants. Its validation matrix lists DDR4
WiFi rev 1.1 and a DDR5 board rev 2.1. The MS-7D25 board identified as PRO Z690-A WIFI rev 2.0 reports SMBIOS memory type 34 (DDR5). This identifies the DDR5 variant but does not
establish a match to the published validation revision.
Verify the complete board product string and installed DIMM generation before
selecting a board-specific package. Q35 results are emulation evidence only.
[Dasharo MSI validation matrix](https://docs.dasharo.com/variants/msi_z690/hardware-matrix/)
