# MRML Gigakernel design

The Gigakernel is the privileged core of MRML OS. It is designed to launch
ordinary applications and services only in admitted, supervised microVMs.
If isolation or a required resource is unavailable, the workload does not
start. There is no native fallback inside MRML OS. The Windows and Linux
host tools are separate programs, not an alternate execution mode.

## Hardware discovery and driver supervision

The hardware supervisor is a service, not part of the privileged kernel.
It consumes a complete, generation-tagged PCI inventory from a trusted
platform provider. For each xHCI controller it requests a separate driver
microVM, keyed by PCI segment, bus, device, function, and controller
incarnation. USB peripherals remain beneath their controller's driver;
drivers are not shared across controllers. A failed driver launch has no
native fallback. Removal or replacement stops routing and retires that
controller's VM before reusing its address. Unrelated controllers stay put.

An opt-in QEMU fixture enumerates two real emulated xHCI functions and
checks that each produces one distinct launch request. A second scan
retains both. It records requests and does not launch driver guests.
A separate admission adapter now matches each request against an
independently supplied controller binding and live control capability,
rejects descriptor or incarnation changes, and prepares only a distinct
Total MicroVM route in the existing kernel table. It grants no device
mapping and starts no guest. The QEMU test verifies both requests prepare
separate domains against a fixed test catalog. A separate hosted KVM lifecycle fixture uses synthetic controller
snapshots and the same admission adapter to run two distinct signed,
device-free diagnostic guests. It verifies that retiring one withdraws
its route without stopping the other, and that a failed constructor
publishes no running guest. This is not an xHCI driver guest or a combined
QEMU-to-KVM device test. Production inventory transport and
the platform adapter that binds each launch to independently admitted
controller, interrupt, and DMA capabilities are not wired yet. Inventory
data itself never grants those capabilities.

## Input driver services

Input decoding is split into five microVM-only service components: PS/2
keyboard, PS/2 mouse, USB keyboard, USB mouse, and USB tablet. A shared
i8042 broker must own the PS/2 ports and route keyboard and auxiliary
bytes separately. The broker's tested routing core separates command
replies from input, bounds work and queues, and quarantines an affected
stream after loss until the owner re-establishes its input boundary. It
contains no production port reads. The opt-in Linux QEMU test runs a
private emulator and verifies that its actual i8042 output reaches
only the corresponding keyboard or mouse decoder. Neither decoder
runs in a guest in that test. Each USB controller keeps its own driver microVM and
will route just the admitted HID interface reports to the input service.
Input services do not receive raw I/O ports, controller mappings, or DMA
access. This keeps a USB mouse and keyboard separate even if they share
one controller or are part of one composite device.

The PS/2 cores cover scan set 2 and standard three-byte mouse packets.
USB keyboard and mouse cover HID boot protocol; the tablet covers the
bounded QEMU-style absolute pointer profile, not pen pressure or touch.
In the disposable QEMU fixture a direct full-speed boot keyboard uses a
scoped xHCI controller, an eight-byte EP0 and an eight-byte interrupt-IN
report. The driver checks configuration and SET_PROTOCOL completions,
accepts reports only while that connection remains current, and retires the
emulated controller afterward. QMP key presses and releases reach the
hosted desktop through that USB path. The opt-in KVM test runs the controller driver in a signed guest
against disposable QEMU xHCI. That guest performs HID configuration,
selects boot protocol, and reads interrupt-IN DMA through an emulated
resource broker. The monitor does not run a second USB driver. It checks
the reports against a separate signed decoder and also runs them through
both native-runtime inboxes before the validated presses enter a signed
desktop guest. That guest maps them to terminal events and the fixture
checks the H and I glyphs in memory. The test host still coordinates these
components; it is not a native supervisor boot or hardware scanout.
Production device ownership and
the boot-time route into the desktop are not wired. Device reports cannot
directly interact with a trusted prompt;
the existing [accessibility and authority rules](ACCESSIBILITY.md) apply.

The hardware supervisor also has a native-runtime keyboard input route.
Its test uses two real Gigakernel task inboxes. A signal-only endpoint
carries each eight-byte report to a separately admitted decoder task;
a second signal-only endpoint carries only decoded presses to a separately
admitted desktop task. Both legs check the kernel-stamped endpoint and
sender, connection generation, and sequence. Withdrawing the upstream
grant also invalidates any queued downstream press. The desktop's normal
focus policy rejects typing before the terminal has focus, and CLISHELL
responds to the subsequent ``echo hi``. This is a hosted test of native
runtime code, not execution of the native supervisor or the three guests.
The route does not grant hardware access. The platform still needs to
prove xHCI and DMA custody and invoke these routes at live startup.

A separate translated PS/2 fixture runs an isolated signed broker/decoder
against QEMU i8042 and an independently signed desktop guest. A synthetic
GOOG000A node with a PNP0303 alias corroborates the fixture's keyboard
route despite a clear FADT legacy bit. The emulator owner verifies the
translated scan mode and grants only intercepted byte reads of status
and data, in that order and only while the exclusive test claim is live.
Decoded events go through a diagnostic mailbox to the desktop seat and
its CLISHELL; unfocused input, empty polls, and retirement produce no text.
This does not claim that the Chromebook currently exposes the same
evaluated namespace or that a physical controller has been claimed.

## Boot display and compositor service

UEFI GOP mode selection stays in the loader: GOP is a firmware boot
protocol, not a runtime display service. After boot, the compositor
microVM renders into private memory. A trusted output owner must authorize
presentation separately; the guest receives no physical framebuffer
address, firmware interface, or raw device mapping. The compositor has no
direct native-paint entry point.

The signed hosted compositor probe already proves a private raster capture.
Hosted projection tests now take a captured frame from a live admitted
route and copy it into a bounded output, including different source and
output strides and RGB/BGR ordering. The copy preserves pixels outside
its rectangle and refuses retired routes, unauthorized or replaced outputs,
and incompatible geometry. Normal boot still does not launch a compositor
or present its frame on real hardware. See [the reported fixture scope](ISOLATION_PLACEMENT.md).

## How the Gigakernel compares

Gigakernel, named after Gigachad, is MRML's name for its experimental
virtualization-based kernel design. It shares the small privileged core and
capability principles of conventional small-core systems. The
[Hyperkernel research project](https://syslab.cs.washington.edu/papers/nelson-hyperkernel.pdf)
also used hardware virtualization, but focused on formal verification of a
bounded kernel interface. MRML's defining choice is mandatory microVM
placement for ordinary workloads. Whether this warrants a distinct kernel
classification remains open. The name makes no claim of priority, formal
verification, or production readiness.

## Isolation boundary

- The privileged core supplies launch, memory, communication, and resource
  enforcement. Policy, filesystems, and ordinary drivers belong in isolated
  services where the required mechanisms exist.
- Cross-VM links require explicit, scoped, revocable capabilities. An
  executable signature establishes provenance; it does not grant access to
  another guest, memory, or devices.
- Stop new work before retiring a guest or device lease. Verify that mappings
  and device access are withdrawn before reusing pages. Quarantine uncertain
  resources rather than returning them to the allocator.
- Firmware, the loader, the virtualization substrate, and the fixed recovery
  mechanisms are part of boot or recovery, not a second workload mode.

See [Architecture](ARCHITECTURE.md), [Security](SECURITY.md),
[Isolation placement](ISOLATION_PLACEMENT.md), and
[Application platform](APPLICATION_PLATFORM.md) for the normative design.

### Core to verify

Keep only the mechanisms that must enforce isolation in the normal
Gigakernel. Everything else should justify its place as either a bounded
boot/recovery component or a separately admitted microVM.

| Keep in the privileged core | Run outside it |
| --- | --- |
| Validate the authenticated handoff and bind the first supervisor to owner policy. | The authenticated loader handles firmware and release assembly. The supervisor service chooses what to run after bootstrap; the kernel checks the authority for each request. |
| Own CPU and guest entry/exit, physical frame ownership, second-stage mappings, IOMMU containment and interrupt delivery. | An inventory service interprets platform discovery, and individual driver microVMs own protocol and device policy. Hardware access is scoped to the assigned device. |
| Enforce capability derivation, bounded communication, scheduling and safe retirement. | Service management decides when to launch, restart or stop guests. Filesystems, network and firewall policy, input decoding, the compositor, accessibility and user interfaces stay in services. |

For eventual formal verification, start with the actual normal release
profile, not every source file in the kernel library. Record reachable
privileged code and dependencies by commit and build profile, including
assembly and unsafe Rust; executable section size is a trend, not a proof
or a complete trusted-code inventory. Specify and check frame ownership,
mapping and permission invariants, capability non-amplification, and safe
revocation at the small kernel interfaces. Track boot-chain, toolchain,
CPU and IOMMU assumptions separately. Moving code out is only a security
improvement if it loses ambient privilege and cannot bypass those
interfaces. This is a verification plan, not a verification claim.

## What has been verified

| Area | Evidence | Limit |
| --- | --- | --- |
| Boot and VMX | Authenticated QEMU/OVMF boot reaches the kernel. Chromebook diagnostics exercised VMX guest entry and the kernel PE entry probe. | Diagnostic guest entry is not a normal installed-system boot. |
| Hosted microVMs | Signed hosted fixtures exercise supervised launch, communication, and retirement. The storage read fixture uses a scoped shared page and checks withdrawal. | Check the [platform results](PLATFORM_TESTS.md) for exact backend and fixture coverage. |
| USB write in a guest | A signed guest updates the three expected bytes in a preallocated `PROBE.TXT` through emulated xHCI on USB 2 and USB 3. It flushes, reads back, and retires; the host checks the entire disk image. | This is an exact fixture, not a general FAT32 writer or a physical USB write. |
| Chromebook USB | A read-only EFI diagnostic measured 34 scratchpad pages at 4 KiB each and confirmed that firmware still owns the controller shared with the boot stick. Software-model tests exercise buffered startup, cleanup retry, and refusal when the handoff prerequisites change. | No firmware ownership transfer, physical DMA activation, or physical write was tested. |

The recorded x86-64 release baseline at `a9ca7377` had 35,133 virtual
bytes in the kernel PE's executable section, excluding the loader and
virtualization backends. This is a dated build measurement, not the size of
the trusted computing base. Remeasure when normal boot starts admitted
service microVMs.

## Current work

The kernel PE has a separate `normal_boot` build profile. It uses the same
bounded loader-handoff decoder as the bring-up builds, checks the release
boot policy on the bootstrap CPU, and then parks without launching anything.
It validates the memory map without materializing the unused region array
or constructing the bring-up context. It still rejects an installed UEFI
recovery identity without its matching route.
This profile rejects diagnostic features at compile time. The existing
default and opt-in probe builds are unchanged in purpose; they are not
alternate operating modes. Selecting `normal_boot` builds a kernel PE, not a
complete boot image or a working installed system. In the November 28, 2026
Windows-hosted x86-64 release build with release floor 1, removing the unused
context reduced executable bytes from 34,253 at `d14abc95` to 32,669. The
whole PE went from 46,592 to 44,032 bytes; writable data stayed at 8,192
virtual bytes. The next cut excluded the QEMU-only USB PCI and copied DXE
record decoders from normal boot, including its observation profile. Both
reject those handoff flags, while bring-up builds still understand them.
Normal boot still validates DMAR and MCFG when present and uses the same
release, supervisor-selection and recovery checks. The same release build
measured 31,197 executable bytes and a 42,496-byte PE after the cut;
writable data was unchanged. These are bootstrap sizes, not full-runtime
or trusted-code measurements.

Size regression check, same host, profile and release floor: the leanest
measured checkpoint below had 22,253 executable bytes and a 33,792-byte
PE. Later normal boot checks for the retained supervisor image, owned
page tables and DMA inventory grew the image back toward the baseline;
the comparison is not a per-feature byte breakdown. At `6be062e4` and
after adding the diagnostic USB keyboard transport, the normal release
measured 34,221 executable bytes and a 46,592-byte PE: 32 fewer executable
bytes than before the reductions and the same file size. The keyboard
diagnostic added no bytes to the normal kernel image. Record any later
regression with its build, measured delta, reason and keep-or-revert
decision; do not drop an isolation check just to meet a byte count.

The DMA inventory aperture-conflict check is retained for a concrete safety
benefit: boot rejects contradictory physical roles before any future live
register access. The same build measured 34,621 executable bytes and a
47,104-byte PE, up 400 and 512 bytes from the preceding build and up 368
and 512 bytes from the pre-reduction reference. The mapped image remained
61,440 bytes. This is intentional check cost, not runtime or service code.

The separate `normal_boot_observed` fixture uses the same policy entry and
emits fixed, non-authoritative QEMU trace records for invalid configuration,
policy rejection, or policy acceptance. The shipping profile has no such
trace output. `mrml usb test-normal-boot-policy OVMF_CODE OVMF_VARS QEMU`
uses a disposable MRML-signed image, records the exact kernel digest and
embedded release floor, and checks that unenrolled OVMF is rejected by the
kernel. The command does not enroll firmware keys or provision a TPM.

On 2026-11-28, a separate QEMU 11.1.3 q35/TCG experiment at `7816741e`
used SMM-protected OVMF 4 MiB Secure Boot firmware, private copies of its
variable store, and a disposable certificate to sign the EFI loader. The
inner MRML packages were unchanged. With enrolled OVMF, the unsigned loader
produced no MRML trace during the 18-second observation. The signed loader
reached the kernel's normal-boot policy in both controls:

| QEMU configuration | Final kernel trace record | What the run establishes |
| --- | --- | --- |
| Enrolled OVMF, signed loader, no TPM | `MRML:BOOT:POLICY:MEASUREMENT` (49 trace bytes) | The Secure Boot gate passed; the measurement gate did not. |
| Same signed image and enrollment, fresh emulated TPM 2.0 | `MRML:BOOT:POLICY:ROLLBACK` (46 trace bytes) | Secure Boot and the measurement gate passed; authenticated rollback state was absent. |

An empty emulated TPM is not an owner-provisioned release journal. A separate
offline provisioning test used `mrml-sign prepare-release-genesis-slot` to
encode the 200-byte slot for the counter value read from a fresh software
TPM. The counter was 1, so slot 1 was selected. The software TPM returned
the exact bytes under a PolicyPCR session and rejected a password-only read.
That offline test used the emulator's reset PCR state.

On 2026-11-28, an integrated fixture built from `e82c1c92` bound the
release journal to the SHA-256 PCR 7 measurements observed with the enrolled
OVMF firmware. It used the authenticated package loader, required Secure
Boot, TPM measurement, rollback protection, and a coherent manifest, and
supplied five separately signed boot artifacts and the matching build receipt.
On first boot, the TPM trace showed one NV slot write and one counter advance
from the provisioned sequence of 1. The Gigakernel emitted the exact
`MRML:BOOT:POLICY:ACCEPTED` record. A cold reboot of the same image with the
committed TPM state produced the identical 46-byte trace with no slot write
or counter increment. Removing `CUDA.SIGNED` from a copy and starting from
the provisioned state stopped in the loader after reading the journal and
did not write or advance it. That control produced no kernel policy record.

The fixture image's SHA-256 was
`774a532322a9d2684ea457dddc7eb950000f23d1abae7b7a1d39bf8fbb46a143`.
The VM image was the existing zstd probe PE; the CUDA bytes were inert fixture
data. Neither was executed. This establishes kernel policy acceptance and
journal persistence in QEMU only. The kernel still parks without launching a
supervisor. No physical firmware, TPM, USB drive, or service microVM was
exercised.

For the next launch boundary, `BootServiceImage` checks the retained service
envelope against the accepted release number, loader-recorded payload
measurement, and exact single-image PE32+ layout. It returns the checked PE
source, not the loader's legacy native page tables or a launch capability.
The observation profile reports this as a separate `MRML:BOOT:SERVICE:CHECKED`
record, or reports missing or rejected input, and continues to park. A fresh
signed QEMU fixture with the same four required policy gates produced
`MRML:BOOT:POLICY:ACCEPTED` followed by `MRML:BOOT:SERVICE:CHECKED`.
This checks the retained FAT32 service payload; it does not reauthenticate
the release signature, name a supervisor, or start a guest.

The envelope identity and bounds now have their own type, independent of
the loader's native image, stack and page-table addresses. The envelope
checker validates length, kind, release, measured digest and PE32+ source.
The legacy handoff still checks the source against its native layout
descriptor. The `package_boot_normal` loader profile instead emits a
version-3 handoff with an 80-byte envelope descriptor. It retains the
original signed file in a supervisor-only, read-only, non-executable
mapping, without allocating or mapping a native service image, stack or
page tables. This avoids the old one-slot stack and table allocations
(320 KiB) plus the materialized service image. The checked handoff
preserves recovery metadata independently and requires the envelope range
to be wholly reserved. It can carry the same owner-selected supervisor
record when the production policy gates pass. Legacy loader and probe
profiles keep their existing format. This is a boot handoff, not guest
entry or evidence of runtime service isolation.
The envelope-type refactor measured 30,541 executable bytes and a 41,984-byte
PE. Reading both the old and new formats during the transition adds code:
the version-3-capable Windows-hosted release measures 31,853 executable bytes
and a 43,520-byte PE, with 8,192 virtual bytes of writable data. This is
separate from the loader's avoided allocations.

The normal kernel now accepts only version 3. Pair it with the
`package_boot_normal` loader; a legacy loader handoff stops at kernel entry
instead of falling back to native staging. This does not change legacy
diagnostic builds. The same Windows-hosted normal release now measures
24,909 executable bytes and a 36,352-byte PE, with 8,192 virtual bytes of
writable data.

The normal entry now checks that a single reserved or kernel memory region
covers the entire retained envelope during the existing memory-map scan.
It does not replay the map when there is no region consumer. The signed
container decoder also computes the payload hash once; the kernel compares
that same computed hash against both the container declaration and the
independently authenticated handoff measurement. No check was moved out of
the kernel. With the same Windows-hosted release build, the result is
24,445 executable bytes and a 35,840-byte PE, with writable data unchanged.

The PE reader checks fixed-size header records before reading their fields.
It retains a bounded slice of section records rather than recomputing each
record's byte range. Image limits, overlap, page permissions, entry points
and relocations are still checked. This brings the same normal release to
23,965 executable bytes and a 35,328-byte PE, with writable data unchanged.
Reading the data directories and relocation block headers as complete
records trims this to 23,901 executable bytes. Each referenced directory
still has to fit inside the declared optional header; the existing
relocation limits and checks still apply. The PE file size is unchanged.

Normal boot now uses one non-returning exception handler instead of
including the diagnostics' per-vector trap-frame capture code. The IDT
and its gate permissions are unchanged, and double faults still use their
dedicated exception stack. Diagnostic profiles keep the per-vector
handlers. The normal release now has 23,661 executable bytes; the PE
file remains 35,328 bytes.
Keeping unused probe-only interrupt and user-call entry stubs out of the
normal profile lowers that to 23,485 executable bytes and a 34,816-byte
PE. The normal exception gates and the diagnostic profiles are unchanged.

Normal boot now validates one shared halt handler and fills the interrupt
table directly, then sets the breakpoint, overflow, and double-fault
entries to their existing gate settings before loading the table. This no
longer builds a temporary array of identical handler addresses or checks
those addresses repeatedly. The normal release has 22,765 executable
bytes and a 34,304-byte PE.

The handoff decoder bounds the fixed header and memory-region table
before reading their fields. It walks complete region records without
recomputing byte offsets for each field, while retaining canonicality,
ordering, overlap, and retained-memory coverage checks. The normal
release is now 22,253 executable bytes and a 33,792-byte PE.

The next boundary now has a tested owner selection record for exactly one
release manifest and one measured service image. Its fixed 152-byte format
starts with the supervisor role tag, followed by the little-endian release
number and two SHA3-512 digests. The record cannot authorize itself: the
caller must supply its SHA3-512 pin from independently authenticated owner
policy and the manifest identity from coherent release admission. A publisher
signature, build receipt, or generic service kind is not a substitute.

Once selected, the image can be staged from the checked PE bytes into a
separate, exact-size non-executable buffer. This stage returns a guest virtual
entry address and the PE region permission plan; it does not adopt loader
mappings, allocate guest frames, install EPT, or enter VMX. Hosted tests cover
missing owner selection, a different manifest or release, a different service
digest, invalid destination sizes, zeroed padding, and non-writable executable
pages.

An owner building and enrolling the UEFI loader can now opt in by setting
`MRML_BOOT_SUPERVISOR_PIN_HEX` to the 128 hexadecimal characters of the
selection record's SHA3-512 digest. The loader reconstructs the record from
the authenticated release and verified service; the boot volume cannot supply
the pin. This option requires Secure Boot and the coherent signed release and
TPM journal path. A malformed or mismatched pin stops boot before journal
publication. For this opt-in path, complete PCR 11 measurements, including the
owner selection, must succeed before the journal advances. Use a journal
authorization policy not invalidated by the PCR 11 extensions, such as the
PCR 7 fixture policy. Leaving the pin unset preserves the existing boot check
and does not select a supervisor.

In enrolled OVMF with a copy of the already-committed software TPM journal,
the matching loader reached `POLICY:ACCEPTED` and `SERVICE:CHECKED` after
seven PCR 11 extensions. The mismatched loader reached the selection check
but failed before any PCR 11 extension or kernel policy acceptance. Neither
cold boot issued a journal write or counter increment. This compares the
loader checks against the same existing signed artifacts; it does not test a
fresh journal transition, a physical TPM, or supervisor execution.

The loader now appends the measured selection to a bounded version-2 handoff.
Version 1 remains valid and carries no selection. Version 2 is rejected if
any production boot-evidence flag is absent, the retained service or release
does not match, or the trailer digest is inconsistent. The digest detects
corruption; it is not a second signature or an independent trust root. The
kernel relies on the authenticated loader, then checks the retained PE bytes
before accepting the selection for further work. The observation profile
distinguishes a checked and a missing selection. There is still no guest
allocation, mapping, entry, or native fallback.

Enrolled QEMU verified this handoff end to end at source commit
`0349376ed32be9da2ca0d26ec050a50b3fdf630e`. Two loaders signed by the same
disposable enrolled certificate used the same freshly signed release and
separate copies of its initial software TPM journal. The matching pin
produced `POLICY:ACCEPTED`, `SERVICE:CHECKED`, then `SUPERVISOR:CHECKED`.
Seven PCR 11 extensions preceded one journal write and one counter increment.
The unpinned control accepted the release and checked the same service, but
reported `SUPERVISOR:MISSING`; its six PCR 11 extensions did not include the
selection. The matching image then cold-booted with the committed journal:
the same 101-byte trace returned, with seven PCR 11 extensions and no journal
write or counter increment. Its image SHA-256 was
`cf34b28aedc378848aaa71af291bccc255d08b17be3e38b8918ab5d3c4c3fc52`.
This verifies selection and journal behavior, not execution: the selected
FAT32 PE was a fixture, and neither boot entered a service microVM.

The version-3 handoff was then tested at `d522e278` under enrolled
OVMF Secure Boot with a software TPM. Two signed loaders used the same
freshly signed release and independently provisioned copies of the journal.
Both emitted `HANDOFF:ENVELOPE` and `POLICY:ACCEPTED`. The pinned variant
reported `SERVICE:CHECKED` and `SUPERVISOR:CHECKED`; all seven PCR 11
extensions preceded one slot write and one counter increment. The unpinned
control reported `SUPERVISOR:MISSING` and `SERVICE:CHECKED` with six PCR 11
extensions. It also committed its release once. A cold reboot of the pinned
image reproduced its exact 128-byte trace with seven PCR 11 extensions and
no slot write or counter increment. The pinned image's SHA-256 was
`714aafc4dbc965c3ee65b27d1014d18f1c1d9cd71e9e9dbc345253d83b14928d`.
No guest was entered.

Repeating all three tests with the narrower, v3-only normal kernel produced
the same traces and TPM command counts. The pinned image's SHA-256 was
`634466bc23263c914e19b535bc5197ddbf0d79c5c53fe4ef807c8a721b209e99`.
Its paired trace (initial and cold) had SHA-256
`dab4bc081827a544a8061f8c3f4c5c52a50a90671a502b145e3d7c9aa96a0b25`.

The next guest-memory step now has a hosted-tested reservation and layout
builder. It consumes page-aligned free RAM from the boot allocator, rejects
the null page and out-of-width addresses, and keeps host-physical,
guest-physical, and PE virtual addresses separate. Only the PE headers
and sections appear in the proposed guest map: headers are read-only and
non-executable, code is not writable, and gaps are left unmapped. The PE
can be initialized through an exact-size non-executable view of the reserved
range. Normal boot does not yet provide that view or install these mappings,
so this is not EPT, guest allocation on hardware, or guest-entry evidence.

The supervisor reservation can now build a private, inactive four-level EPT
for the image. The builder accepts only fresh, zeroed tables outside the
image reservation and installs exact read-only, read/execute, or read/write
4 KiB leaves. Unmapped PE gaps remain absent. Hosted tests inspect the
actual table entries and reject reused, dirty, out-of-width, or exhausted
table storage. No VMCS receives this root. Guest linear page tables, stack,
concrete physical backing setup, and execution remain separate work.

The supervisor bootstrap can reserve distinct physical backing for a guarded
stack and guest page tables. Its inactive linear address space starts from an
empty guest CR3, maps only the PE regions and the writable, non-executable
stack, and leaves the guard unmapped. Hosted tests walk the resulting entries,
confirm that they point to guest physical addresses rather than host frames,
and verify that the stack and unused table pages are zeroed.

The same reservation can now build one inactive EPT covering the sparse
image, stack and guest page-table backing. The last two are writable and
non-executable; the initial linear tables do not map their own pages. The
guard and image gaps remain unmapped, and EPT table frames are host-only.
Both roots are returned together only after the complete build succeeds.
Late allocation or build failure is terminal for the one-shot bootstrap:
no root is published, and partially reserved or initialized frames are
not reused in that boot. Hosted tests check both translations and late
exhaustion.

The host mapping plan now specifies four exact high-half, supervisor-only,
writable and non-executable ranges for the reserved frames. Its preflight
checks every page and rejects a different root, missing/wrong permissions,
or another mapping to the same physical frame in that root. It does not
read or write the backing ranges. These are structural checks only:
the installer can now fill four reserved ranges in an inactive hierarchy
with preallocated table paths. It rejects an occupied slot, missing table
path, or backing-frame alias before any leaf write, allocates no new table
frames, and checks the completed root before returning it. A late store
failure leaves no returned root to activate. A fresh-window path can also
build the empty leaf tables in a detached branch under a single unused
high-half root slot. It leaves that slot untouched if allocation runs out,
and never writes into any other branch. The strict v3 decoder can now
capture its complete checked memory map for the monotonic allocator.
Hosted tests use that map to reserve supervisor backing from free regions
only; malformed handoff bytes leave the map scratch storage untouched.
When the normal UEFI loader admits an owner-selected supervisor, it now
reserves a separate 256-page host-table arena before ExitBootServices.
The loader maps it supervisor-only, writable, and non-executable, then
checks the final LoaderData extent and tags those pages non-Free in the
strict v3 handoff. Unpinned boot does not reserve this arena. The tag is
not proof of active translations, cache policy, or DMA containment. Normal
kernel entry does not use the arena or start a VM yet.
For an owner-selected supervisor, normal kernel entry requires the arena
and compares the live CR3 with the root built and passed by the trusted
loader. With interrupts still off, it checks every supervisor RW/NX
identity mapping and rejects physical aliases or arena frames already in
use as page tables. This is a read-only structural preflight, not authority
to write the arena or a substitute for the remaining cache and device checks.

Enrolled OVMF Secure Boot and a disposable software TPM exercised that
preflight at `3b70bcceb37915da3f867650ac0c97551dd9e663`. The pinned
QEMU q35/TCG boot reported `POLICY:ACCEPTED`, `HOST-TABLES:CHECKED`,
`SERVICE:CHECKED`, then `SUPERVISOR:CHECKED`. Seven PCR 11 extensions
preceded one TPM journal write and one counter increment. A cold boot
from the committed journal reproduced the exact 158-byte trace with no
journal write or counter increment. The unpinned control checked the
same retained service, reported `SUPERVISOR:MISSING`, skipped the arena
check, and made six PCR 11 extensions. The pinned disk image's SHA-256
was `5548f634ae6956be1c6d43ffafb5af357ed0a4da8d111a3f4f41631fd2c3f5f8`.
This verifies the structural check on the authenticated boot path in an
emulator. The kernel did not write the arena or launch a guest.

After the structural check, the selected-supervisor path now also requires
write-back caching across the entire arena on the boot CPU. It reads the CPU
cache controls, PAT entry and variable MTRRs without changing them. It
rejects unproven ranges, including any overlap with a non-write-back range.
This check does not establish device DMA exclusion, prove cache policy on
other CPUs, or enable arena writes.

Normal boot also checks the complete page-rounded retained supervisor source
against the loader's expected root before inspecting the image. Every page
must be an identity-mapped, supervisor-only, read-only, non-executable RAM
mapping, with no other CPU mapping or page-table frame using that backing.
This verifies CPU page tables, not device DMA isolation or owner authority
to start a guest. The kernel still stops without creating a guest.
The normal release build is 47,616 bytes, with 35,261 executable bytes,
up 512 and 640 bytes from the preceding build. The mapped image remains
61,440 bytes. This growth is retained because it rejects a writable or
aliased source before the kernel treats it as immutable.

An enrolled OVMF Secure Boot test at `5907f635be678ca78840f0a366d0780b9394a53f`
reached `SERVICE:SOURCE-MAP-CHECKED` in QEMU 11.1.3 q35/TCG with one
`max` vCPU, a signed owner-pinned loader, a fresh coherent release, and
a separately provisioned software TPM. The Intel-IOMMU run then stopped at
`HOST-DMA:INVENTORY-REJECTED`; a separately provisioned copy without an
IOMMU stopped at `HOST-DMA:INVENTORY-MISSING`. Each initial boot performed
seven PCR 11 extensions, one journal-slot write, and one counter increment.
A cold boot from a copy of the committed IOMMU run reproduced the exact
207-byte trace and seven PCR 11 extensions without a slot write or counter
increment.

- Initial disk image SHA-256: `fdf7d31d5c644e1cd69db4bc40b4021fccd5abc9f3d1fcc8f67540e7b217866c`.
- IOMMU initial/cold trace SHA-256: `9c5f0fd8e46f0a08aa8e19d450bba28e20d48c53c833d1de4275a6b0d0ea8348`.
- No-IOMMU trace SHA-256: `b7f331d8d6ef8b39a66f563115c237d41c1680c9c75d0681a51dd88077c68ad5`.

These tests verify the source mapping on the admitted boot path, not the
later content check, guest entry, or physical DMA isolation. Neither
machine reached any supervisor execution or host arena writes by the kernel.

The same owner-pinned image and kernel also reached the accepted inventory
and supervisor-content paths with a synthetic firmware table in a
disposable enrolled QEMU boot. QEMU supplied its own MCFG; the two runs
supplied separate checksummed 64-byte DMAR tables via `-acpitable`, with
no emulated Intel remapper attached. Each table described one segment-zero
DRHD; only the coverage flag and corresponding checksum differed. The
include-all specimen reached `HOST-DMA:INVENTORY-CHECKED`,
`SERVICE:CHECKED`, and `SUPERVISOR:CHECKED`. The uncovered control
stopped at `HOST-DMA:INVENTORY-REJECTED`, without either content marker.
Both used fresh copies of the same provisioned software TPM state.

- Include-all DMAR SHA-256: `35d5073e08ed4a3d560b93bc563abd325344985bab4229c16a3fb75598886709`.
- Uncovered DMAR SHA-256: `0f7ca81b6f2e1ac7b59dcbd5d11bf73c5cdae130851b606699c75f6b5a5d4403`.
- Accepted trace SHA-256: `cd1c468d23a599af2f644efcf828cc152c2272aa48d0d8968a2de48c0f57234c`.

This is a positive control for firmware metadata and retained-image
validation, not for IOMMU programming, live protection, or guest entry.
The unmodified boot path halted without writing its host arena.

The native rejection was independently reproduced from the actual
enrolled guest's memory. The checksummed XSDT pointed to a 120-byte DMAR
and 60-byte MCFG, each byte-identical to the corresponding copy in the
kernel's strict v3 handoff. Using that handoff's exact 256-page arena,
the hosted kernel parser returned `UncoveredSegment`, not a malformed
table or range collision. MCFG described buses 0–255 in segment zero,
but DMAR described only six PCI endpoint scopes and one I/O APIC scope,
with no include-all remapper. The captured tables are now a regression
test for that verdict. Normal admission still requires segment coverage.

On enrolled QEMU q35/TCG, the signed cache-check fixture emitted
`HOST-CACHE:CHECKED` after `HOST-TABLES:CHECKED` and before the retained
service check. Its 187-byte trace has SHA-256
`d118172252783dadd3b9e427d8bb0bb929876f9cfc6dcd690b18a5c3c8866639`.
Hosted tests cover a full 256-page range above 4 GiB and reject missing
write-back coverage and a non-write-back overlap on the final page.

The VT-d inventory preflight now compares the firmware DMAR and PCIe
configuration descriptions against the exact host-table arena. It retains
both scoped and segment-wide units, rejects missing segment coverage or
unhandled remapping records, and rejects overlap with reserved DMA memory
or a declared register/configuration window. It also rejects physical overlap
between remapper bootstrap pages, PCI configuration windows, and firmware
reserved DMA ranges, independently of the arena. This checks declared geometry
only, not register ownership or a capability-derived extended aperture. For an
owner-selected supervisor,
the loader now retains the bounded DMAR and MCFG snapshots together with the
selection in its v3 handoff, without allocating a diagnostic DMA buffer.
Normal boot checks the copied inventory after the arena's mapping and cache
checks. It stops if either table is missing, malformed, or inconsistent with
the arena. A passing inventory is not evidence that all DMA requesters are
accounted for or blocked. A later gate must verify live remapper ownership,
block translations and drain stale device traffic before handing out any
writable arena view.

A separate read-only remapper plan requires every scoped and include-all
unit's fixed register page to be independently classified as MMIO in the
final boot map. It plans one exact supervisor read-only, non-executable
page per unit and can check the existing mappings for aliases in the
expected CPU root. The plan is not wired into normal boot and does not
read registers, establish ownership, or cover extended register offsets.

A bounded observation helper now samples the four fixed capability, global
status and root-address registers twice through a supplied read-only source.
It rejects unavailable, width-invalid or changing samples and decodes the
advertised layout without touching a dynamic offset or following a table
address. Hosted tests use modeled values, not hardware reads. Matching
samples are not evidence that translation is active, that the advertised
aperture is mapped, or that DMA is contained.

The plan can also sample all inventory units in order through that supplied
source. A missing or unstable observation rejects the entire set and
identifies the exact unit that failed. A successful set still does not
establish read authority, ownership or containment.

The advertised register footprint can now be checked beyond the first
page. Every unit needs a layout associated with its exact segment and
base. Its full page-rounded footprint must be classified as MMIO and
must avoid other remappers, ECAM, firmware reserved DMA ranges and the
host table arena. This is a geometry check, not a live mapping or
device ownership claim. Normal boot does not yet call it.

The full-range check can consume the complete fixed observation set directly.
Observations retain their PCI segment and physical base, so an extra or
different remapper cannot substitute for a missing unit by array position.
This binds the supplied data to the planned keys, not to live hardware.

The fixed VT-d register plan can now use the same detached subtree
builder and exact leaf verifier as ECAM. The builder checks the expected
inactive parent, rejects occupied virtual slots and physical aliases,
and leaves the parent unlinked on success or allocation failure. This
does not modify the active root or establish permission to write tables
on hardware.

The remapper branch also reports its exact number of scratch frames,
including extra tables when the virtual window crosses 2 MiB or 1 GiB
boundaries. Its proposed backing must fit entirely in final-map host-table
RAM without overlapping the separately assigned ECAM or supervisor slices.
This check does not open the backing or establish live DMA exclusion.

The same sampler passed against QEMU 11.1.3's q35 Intel IOMMU model in
Arch WSL. The CPU was paused, with no disk, USB controller or physical
device passed through. The fixture uses independently constructed DMAR, MCFG and memory
records to check the plan, then reads the emulated register page through
qtest. It validates the observed one-page extent and rejects the same
observation when that page is classified as reserved RAM.
The fixture issued exactly eight fixed register
reads and observed that translation and the root pointer were inactive
and the root address was zero. It issued no register writes. This tests
the emulated register interface only; it does not test installed CPU
mappings, guest launch or hardware DMA containment. The existing
emulated USB keyboard check passed in the same run.

Run the package with `mrml test org.mrml.test.usb-fat32-qtest --target linux`,
then invoke its `mrml_usb_fat32_qtest_tests` test binary with
`--ignored --nocapture --test-threads=1` to exercise both opt-in checks.

The signed q35 UEFI diagnostics now also run the fixed VT-d sampler
through the booted CPU's verified read-only mapping after the private host
release. The sampler reads CAP, ECAP, GSTS and RTADDR twice without
following the root or writing registers. The separately gated writable
diagnostic path is unchanged. The QEMU 11.1.3 `mrml usb test-dma-map` suite
passed on Arch WSL, including valid and invalid release cases. This uses
the fixture mappings and is not evidence of production DMA exclusion.

The passive fixture loader now builds those exact Q35 device leaves in a
detached subtree, verifies the whole subtree, and links it into the
inactive root with a single parent entry. The device window has its own
top-level paging slot; the DMA scratch RAM is outside it. The booted kernel
independently checks the active leaves before the host release. An allocation failure or
an existing alias cannot publish a partial window. This exercises the
shared detached builder with real UEFI table pages and emulated devices,
not a production scratch reservation, live root modification, or DMA
containment. Writable and no-mapping specimens stay on their separate paths.

After the last successful passive read, the signed fixture checks the
entire active subtree again, allows only the CPU's accessed bits to
differ, and clears its top-level entry. The boot CPU invalidates every
page in the former window and checks that no mapping of those device
frames remains in its root before emitting the result. The table frames
are retained until shutdown; this is not a general reclamation or
multicore shootdown mechanism. It does not affect normal boot or the
separately gated writable fixtures.

The enrolled QEMU control without an IOMMU stopped at
`HOST-DMA:INVENTORY-MISSING`. With the default QEMU 11.1.3 q35 machine and
an emulated Intel IOMMU, the kernel received the copied inventory and
stopped at `HOST-DMA:INVENTORY-REJECTED`. That machine reported only an
explicitly scoped remapping unit, not an include-all fallback. Neither
control started a guest or modified the arena.

A separate hosted-tested check handles explicit PCI routing without accepting
a firmware list as complete. It compares every conventional requester ID in
bounded ECAM windows with an independently supplied set of expected device
IDs and remapper bindings. A missing, extra, changed, or unrouted device
fails the check. Normal boot does not call it yet: ownership of the config
windows, stable topology, requester aliases, and traffic outside those
windows still need independent evidence.

The expected list and exact ECAM windows can now be matched to an
independently authenticated owner pin before use by the requester check.
The versioned digest binds window geometry and each function's identity and
remapper address. Neither a matching pin nor a matching PCI scan proves
live DMA exclusion.

The same versioned bytes can now carry an owner PCI policy. The decoder
checks the exact MCFG windows, bounded record counts, canonical order, and
the independently supplied pin before copying any requester into the
caller's storage. The optional `normal_boot_owner_pci` build profile
embeds the approved file (`MRML_OWNER_PCI_POLICY_FILE`, absolute path) and
its independently supplied SHA3-512 pin (`MRML_OWNER_PCI_POLICY_PIN_HEX`)
in the release kernel. The trusted build and release process must obtain
these inputs from the owner, not from the firmware scan. The authenticated
normal boot then checks the pin and the firmware MCFG before the existing
strict inventory check. The observation counterpart is
`normal_boot_owner_pci_observed`; neither profile enables live PCI reads,
arena writes or guest launch. The ordinary profile is unchanged.

In enrolled QEMU, a signed kernel carrying a matching synthetic policy
reported `OWNER-POLICY:CHECKED` before rejecting the explicitly scoped-only
DMAR inventory. A separately signed build with a mismatching pin stopped at
`OWNER-POLICY:REJECTED`, before the inventory check. These runs verify the
normal boot policy check; they say
nothing about live PCI identity, remapping state, or guest launch.

There is now a separate, read-only ECAM mapping plan for the pinned PCI
windows. It requires the final memory map to cover every window as MMIO,
including all buses of a nonzero-start window. A gap or a conflicting
memory type rejects the whole plan. The page-table check requires the
expected root and exact supervisor-only, read-only, non-executable mappings
with the device PAT index and no physical aliases in that root. It does not
install mappings, verify the CPU's live memory type or retired translations,
or read device registers. Normal boot does not use this plan yet.

All windows must fit in one high-half PML4 slot. Before building a detached
branch, a read-only check can verify that the exact boot root's slot is zero
and that no existing leaf or page-table frame covers any ECAM page. It does
not allocate or publish the branch.

An inactive page-table builder can now materialize the branch in separately
approved table RAM. It emits only supervisor read-only, NX device leaves
and leaves the owner root unmodified even on success. An allocation failure
leaves only unlinked scratch tables. No normal-boot publication or register
access is wired up.

The detached verifier inspects the complete unlinked subtree before any
future attachment. It rejects missing or extra entries, altered frames or
permissions, and table frames inside ECAM. It still does not establish table
ownership, DMA exclusion, or live CPU state.

The plan also reports the exact number of new table frames, including extra
levels when a window crosses 2 MiB or 1 GiB boundaries. The builder checks
the finished subtree before returning its descriptor; RAM reservation and
attachment remain separate operations.

An independently chosen RAM base can now be checked against the exact
frame budget and the final boot table reservation. The ECAM subrange must
fit entirely in reserved host-table memory without overlapping the
supervisor's slice or any planned PCI window. An unsplit reservation that
is entirely assigned to the supervisor cannot also back ECAM. This shape
check does not open the memory for writing or prove DMA exclusion.

A separate read-only preflight checks both RAM slices in the expected
active root. Each page must be identity-mapped supervisor RW/NX with no
other mapping of its frame, and the planned ECAM slot and device ranges
must still be vacant. The live BSP preflight additionally requires the
expected paging controls and effective write-back cache type for every page
of each exact slice. It reuses the bounded PAT/MTRR policy check and does not
require the unreserved gap between slices to be write-back. This still does
not prove DMA exclusion, authorize writes, or run on the normal boot path.

1. Connect authenticated recovery to the first admitted supervisor microVM
   on the normal boot path. Verify launch and clean retirement of one real
   service before moving supervision policy out of the kernel.
2. Qualify USB controller handoff with firmware I/O closed and DMA blocked
   across the transition. Verify scratchpad retirement and controller
   isolation before running a physical read or a single authorized write
   to a separate expendable test device.
3. Keep x86-64 the first bring-up target. ARM64 and macOS host support are
   planned; do not infer readiness from portable code or an emulator result.

See [UEFI and Chromebook evidence](platform/UEFI_BOOT_MANAGEMENT.md#read-only-xhci-inventory-before-native-bring-up),
[Storage and USB](storage/STORAGE_AND_OPTICAL.md), [Recovery](RECOVERY.md),
and the [roadmap](ROADMAP.md#current-priority) for implementation detail and
current gates.

## OVMF for secure boot testing

The opt-in OVMF fixture starts from upstream
[edk2-stable202608](https://github.com/tianocore/edk2/commit/2970e5699ba6267f3384ffab20f96647578aebc8);
the local tested tip is `86500268499c61d8ccdb544e460339eb453476a0`.
Stock firmware reports the Q35 ECAM aperture as Reserved. The opt-in build
reports the exact aperture as uncacheable MMIO, without overlapping
descriptors, and the guest read the emulated host bridge after
ExitBootServices. The stock, opt-out, and invalid opt-in controls retained
the Reserved classification. This does not change Secure Boot policy or
establish DMA isolation.

In signed MRML runs, the opt-in OVMF fixture reached
release acceptance and retained source-map checks, but normal boot still
rejected the scoped VT-d table before endpoint sampling. QEMU's advertised
scopes matched routed and bypassed virtual roots; no segment-wide coverage
was added. The separate read-only diagnostic must preserve that distinction.

For the experimental Rust toolchain and the default pin, see
[Toolchain and test-platform forks](human/GETTING_STARTED.md#toolchain-and-test-platform-forks).

## Hosted Alder Lake-U RFDS applicability

The x86-64 evaluator covers the hybrid Intel family 06h, model 9Ah,
stepping 4 signature. Intel also lists this signature on non-hybrid
Arizona Beach, so the classifier requires verified hybrid and core-type
evidence. Linux v6.18 marks model 9Ah at model scope. With same-CPU
capability evidence and a nonzero microcode revision, Atom is affected
in the absence of RFDS_NO. Core remains unknown unless the capability
sample supplies consistent RFDS_NO. Intel documents shared capability
enumeration across hybrid cores, so RFDS_CLEAR alone grants no Core
immunity. Missing or contradictory evidence leaves the result unknown.

The hosted fixture supplies synthetic observations. Native use requires
a same-CPU evidence owner and independent verification of mitigation
completion. Generic cross-domain protection continues to apply.
Retire this row and its tests if the support policy excludes the affected
configuration or a verified permanent replacement covers every remaining
affected transition.

- [Intel RFDS guidance](https://www.intel.com/content/www/us/en/developer/articles/technical/software-security-guidance/advisory-guidance/register-file-data-sampling.html)
- [Intel affected signatures](https://www.intel.com/content/dam/develop/public/us/en/include/software-security/affected-processors-2022tab-may2024.html)
- [Linux v6.18 x86 applicability table](https://github.com/torvalds/linux/blob/v6.18/arch/x86/kernel/cpu/common.c)

## Kernel hardening order

1. Finish live DMA isolation. Prove default-deny hardware ownership and
   requester containment, then verify revocation and drain before reusing RAM.
2. Enable SMEP where supported and seal runtime-immutable boot tables
   read-only. Add SMAP once the legitimate copy paths are verified.
3. Keep mutually untrusted microVMs off sibling hardware threads initially.
   Verify enhanced IBRS (eIBRS) on supported CPUs for host-side branch
   prediction restrictions and use IBPB at trust-domain switches where the
   CPU-specific policy requires it. Check separate branch-history mitigations
   and measure overhead; do not treat eIBRS as a replacement for IBPB or
   as proof of complete Spectre protection. These controls belong in
   Gigakernel/VMM policy, not in the Rust compiler.
   See [Linux's Spectre mitigation notes](https://docs.kernel.org/admin-guide/hw-vuln/spectre.html).
4. Finish enforced IBT and shadow stacks across interrupts and VM transitions.
   Independently test compiler stack probes against the kernel's guard pages.

The experimental cold VT-d activation path now requires two matching
pre-write samples. Remapper geometry must still match the validated
register aperture, the root and global status must be clear, and pending
faults or invalidation commands reject the attempt without writing a
register. This is an extra guard on the diagnostic path, not proof of
production ownership or that requesters have been quiesced.

A separate PCI preflight now couples the owner-pinned requester census with
two bus-master checks around each verified route lookup. It rejects an
enabled requester, an unavailable command register, or a changed identity.
This does not clear PCI command bits, prove outstanding DMA has drained,
or grant configuration ownership. Normal boot does not invoke it yet.

After that census, the selected owner-listed PCIe function can also be checked
for pending transactions. The read-only check bounds the capability walk,
rejects malformed, missing and duplicate PCIe records, and checks Device
Status twice with identity and bus-master rechecks. This is one observation
for a conventional PCIe endpoint, not proof that posted writes drained or
that all traffic is isolated. It does not activate a remapper. See Linux's
[PCIe pending-transaction check](https://github.com/torvalds/linux/blob/master/drivers/pci/pci.c).

QEMU 11.1.3 gives `qemu-xhci` a Root Complex Integrated Endpoint
capability when attached directly to `pcie.0` and a conventional PCIe
Endpoint capability when attached below the isolated fixture's root port.
The direct attachment is outside the pending-status check's accepted
endpoint type. The isolated fixture maps selected functions, whereas the
owner-pinned census must read every function in the exact pinned MCFG
windows, including reads that establish absence. Missing mappings cannot
be translated into absent functions. The normal Q35 DMAR also lacks an
include-all unit for its advertised segment. A signed live integration
needs a complete disposable census mapping and a matching synthetic
routing policy, or a separate typed fixture that identifies which inputs
are synthetic. The existing ECAM builder and verifier only prepare
an unlinked branch and require complete final-memory-map MMIO coverage.
The signed Q35 loader publishes only its fixed diagnostic window.
There is no loader path that reserves and publishes the complete
read-only ECAM mapping and validates it again in the booted kernel.
Keep the result separate from ownership, posted-write
drain, remapper activation and DMA authorization.

The typed pending-status observation reports the selected requester and
its route, the number of census entries checked, and the observed PCIe
capability offset. Hosted tests combine synthetic configuration and
routing fixtures to exercise the complete check. The fixture does not
supply signed QEMU or production routing evidence.

The runtime hardening order above remains gated on live DMA isolation.
SMEP requires activation evidence in the runtime root. Sealing requires
identifying the last writer of each candidate table and verifying runtime
permissions and aliases. SMAP requires exercising legitimate copy paths.
eIBRS and IBPB require CPU-specific activation tests, and CET requires
enforcement across interrupts and VM transitions.
At `defe93f3`, the MRML-signed disposable `mrml usb test-dma-map`
matrix passed on Arch WSL with QEMU 11.1.3 q35/TCG and OVMF 4 MiB.
The passive valid-release and isolated valid-release cases emitted
`0xc6` after exclusive mapping verification, took the rendezvous, and
emitted terminal `0xda` after fixed read-only samples and retirement
of the passive mappings. The BSP then halted. Wrong-release controls
emitted `0xc6` and stopped at `0xdd` before device register reads.
This exercises the exclusive mapping path in the signed diagnostic.
The fixture did not exercise the live pinned PCIe census or the
enrolled normal release path.

The matching Arch normal release builds used the `normal_boot` UEFI
profile, release floor 1 and rustc `6c709eb428d472a3c3d93681c1ba37d44a1c27cf`.
From `e446ae07` to `defe93f3`, executable PE section bytes rose from
35,261 to 35,885, the PE file rose from 47,616 to 48,640 bytes, and
the mapped image stayed at 61,440 bytes. Retain the leaf check because
a restrictive ancestor can hide broader leaf permissions.

The per-CPU IDT now occupies one dedicated 4 KiB page within the same
8 KiB descriptor state. The normal BSP path's last IDT writes are in
`install_exception_tables`, before `lidt`. Diagnostic profiles may
write gates later in `install_descriptor_state` through
`install_user_call` or `install_external`. A runtime seal still needs
the final writer to hand off the exact IDT frame with supervisor
write-protect enabled and an alias-free protected mapping verified in
each root that uses it. The current normal path halts before admitting
a supervisor microVM, so there is no exercised runtime handoff of
those protections. With the dedicated IDT page, the signed
`mrml usb test-normal-boot-policy` fixture reached
`MRML:BOOT:HANDOFF:ENVELOPE` and stopped at
`MRML:BOOT:POLICY:SECURE-BOOT` under unenrolled OVMF. The matching
normal release stayed at 35,885 executable bytes, 48,640 file bytes
and 61,440 mapped bytes.

Normal BSP boot checks the installed IDTR after decoding the handoff
envelope. The base must identify the dedicated kernel IDT page, and
the limit must cover exactly that page. The verifier checks the loader
root, supervisor RW/NX leaf permissions, and exclusive physical backing
before continuing to release policy. The verifier obtains the physical frame
from the active leaf. The trusted loader constructs the relocated kernel
mapping from the authenticated PE and its allocation, but the validated
handoff carries neither an independent kernel physical/virtual placement
record nor an IDT frame. The retained signed envelope describes the
supervisor service. The kernel measurement and expected root cannot supply
an independent expected IDT frame.

This verifies the starting mapping
for a future seal. Supervisor write protection and the runtime handoff
still need separate verification before a seal can be installed.
In signed disposable QEMU q35/TCG on Arch WSL, the normal-policy test
reached `MRML:BOOT:IDT:CHECKED` and stopped at
`MRML:BOOT:POLICY:SECURE-BOOT` under unenrolled OVMF.

Same-toolchain `normal_boot` builds at `febb140b` and `1db2b341`
used release floor 1 and rustc `6c709eb428d472a3c3d93681c1ba37d44a1c27cf`.
The PE grew from 48,640 to 49,152 bytes and executable section bytes
from 35,885 to 36,445. The mapped image remained 61,440 bytes.

The two exact `normal_boot_observed` builds also booted under QEMU
11.1.3 q35/TCG with private copies of the existing enrolled OVMF store
and disposable certificate. The candidate emitted `IDT:CHECKED` before
each policy gate. Both builds reached `POLICY:MEASUREMENT` without
a TPM and `POLICY:ROLLBACK` with a fresh software TPM. With unenrolled
OVMF both stopped at `POLICY:SECURE-BOOT`. This comparison exercised
the enrolled policy path through rollback refusal. Neither image used
a provisioned release journal, so the accepted-release and supervisor
preflights were outside this comparison.

The earlier enrolled source-map fixture was replayed from a private copy of
its provisioned software TPM journal. Its exact trace ended at
`HOST-DMA:INVENTORY-REJECTED` after `POLICY:ACCEPTED` and
`SERVICE:SOURCE-MAP-CHECKED`. The placement-unbound IDT-check build, with
a newly signed coherent release and a privately reprovisioned journal
copy, reached the same boundary and emitted `IDT:CHECKED` first.

The v4 normal handoff appends the physical base, relocated virtual base,
and page-rounded size of the authenticated PE allocation recorded by the
loader during mapping construction. Normal boot derives the expected IDT
frame from the IDT's virtual page within that allocation and compares it
to the active mapping. The older envelope is still decodable for tooling,
but normal BSP IDT verification requires the placement record. The record
conveys placement only. It cannot authorize mapping changes or a guest
launch and does not seal the IDT.

At `b25c1846`, the signed v4 fixture under enrolled QEMU 11.1.3
q35/TCG accepted the coherent release and checked the retained source
mapping. With an Intel IOMMU it ended at `HOST-DMA:INVENTORY-REJECTED`,
matching the pre-placement trace byte for byte. Without an IOMMU it
ended at `HOST-DMA:INVENTORY-MISSING`. Both initial boots extended
PCR 11 seven times and wrote one journal slot and advanced its counter
once. A cold boot from the committed IOMMU journal repeated the same
trace and PCR extensions without a journal write or counter advance.
The signed unenrolled control passed the IDT check and stopped at
`POLICY:SECURE-BOOT`. None of these boots launched a supervisor.

Against the matching `1db2b341` release build, executable bytes
increased from 36,445 to 36,989. The file stayed at 49,152 bytes and
the mapped image increased from 61,440 to 65,536 bytes. The change
ties the expected frame to the verified loader's image placement.

## Kernel address layout randomization

The x86-64 UEFI loader uses a fresh boot RNG sample, separate from its
handoff seed and TPM nonces, to choose the signed kernel image's virtual
base. The reserved high-half window starts at `0xffff_e000_0000_0000`
and fits 2^20 aligned candidates at 64 KiB spacing plus the maximum image
footprint. It does not rely on changing firmware's physical allocation.
The loader applies validated PE relocations to the chosen virtual base,
preserves each section's supervisor permissions, and does not install a
second identity mapping of those kernel pages. Unavailable entropy or
relocations fail the boot instead of falling back to a fixed base.

Three cold QEMU 11.1.3 TCG boots of the same disposable signed diagnostic
package reached a kernel-relative halt at three different virtual bases.
Host page-table inspection found no duplicate mapping of the 15 image
pages on any run. A separate normal-profile QEMU boot reached the relocated
kernel and passed the existing unenrolled Secure Boot refusal test. This
is not evidence of admitted guest launch or bare-metal boot. The loader
does not report the chosen base. This randomizes only kernel image virtual
addresses; early stacks and physical placement are unchanged. It is a
defense in depth, not a replacement for W^X, leak prevention or VM and DMA
isolation.

## Experimental CET and IBT build

The opt-in UEFI loader profile `package_boot_normal_ibt_check` requires
`ENDBR64` at the authenticated kernel PE's exact entry point and verifies it
again after materialization and relocations. The profile separately reports
the boot CPU's IBT and shadow-stack feature bits. It does not set CR4.CET
or program supervisor or guest CET state. The ordinary loader profile is
unchanged.

Oracle 5.1 (`8fc6d5e72fbf92a69b40d7d5382b9e58ce6decf3`) was used for an
experimental Gigakernel UEFI release build on Arch. The packaged Linux
compiler does not ship UEFI libraries. Rebuild the UEFI `core`, `alloc`,
and `compiler_builtins` with that compiler, using
`-Zcf-protection=branch -Cembed-bitcode=yes` for the target libraries
and explicit `-Zcf-protection=branch` for the Gigakernel build. Use an
isolated sysroot and keep the standard release ThinLTO settings. The
linked Oracle image emitted `ENDBR64` at RVA `0x90a0` and measured
48,128 bytes versus 47,616 bytes for the baseline. Both mapped to
61,440 bytes. The ordinary build does not require Oracle 5.1.

In QEMU 11.1.3 q35/TCG, the opt-in loader accepted the Oracle kernel
after both checks, and rejected a separately signed baseline kernel
before allocating or materializing it. The emulator's `max` CPU model
advertised neither CET feature in this run. Oracle PE SHA-256:
`db1608f8b0af141aa274ee48f39b67216b3db9eb988c1ab161600ba758d4e78b`.

To require guest CPU exposure in the disposable QEMU boot runner, add
`--require-cet ibt`, `--require-cet shadow-stack`, or `--require-cet both`
to `mrml package qemu-boot`. This sets QEMU's requested CPUID features
with `enforce`; the test must not silently fall back to a CPU without
them. QEMU 11.1.3 TCG rejects the request, so use a hardware accelerator
and a host that actually exposes the requested features. KVM uses its
supported CPUID table when preparing the vCPU; WHP uses the
platform-provided vCPU model. `mrml-kvm-run --guest-cet` and
`mrml-whp-run --guest-cet` query the installed firmware vCPU's two bits
without running guest code, overriding CPUID, or enabling CET. These
diagnostics do not describe bare-metal service microVMs or prove that a
guest has activated protection. On the Windows test host WHP reported both
bits. A disposable reset-vector CPUID probe also observed both with
QEMU 11.1.0 WHPX and `host,+cet-ibt,+cet-ss,enforce`. The TCG control
observed neither, and requiring both on TCG stopped QEMU before firmware.
The nested Arch WSL KVM vCPU reported neither; QEMU 11.1.3 rejected the
request on that KVM instance.

An OVMF boot of the Oracle image via WHPX stopped before the MRML loader
with firmware `#GP` and RCX `0x3a`, both with CET requested and with both
features explicitly disabled. The reset-vector result is evidence of guest
CPUID exposure only, not a successful Oracle Gigakernel boot via WHPX.

An entry landing pad is not an audit of all indirect targets or evidence
that a processor enforces IBT. Before enforcing CET, separately verify
handwritten transition targets and exception entry, provide supervisor
shadow-stack backing and restore state, and verify the VM entry/exit
policy on a CET-capable test machine. See the
[Intel architecture manuals](https://cdrdv2-public.intel.com/874240/325462-090-sdm-vol-1-2abcd-3abcd-4.pdf).

## Historical evidence

The [full dated engineering ledger](https://github.com/mitchellmachine/mrml/blob/0d898ca0cb8efe215c23413d6928ed85232e6531/docs/GIGAKERNEL.md)
is preserved at the last revision before this rewrite. Use it for prior
probe commands, exact traces, and earlier measurements. A dated result is
evidence for its test configuration, not a claim about today's build.

- 2026-12-02: [Portable SHA3 block absorption](platform/SHA3_BLOCK_ABSORPTION.md). On the two pinned WHP fixtures, median paired time to the first authenticated reply fell by 9.120 and 9.229 ms.

- 2026-12-02: [Hosted periodic scheduler balance measurements](platform/PERIODIC_BALANCE_HOSTED.md). The shortcut preserves target selection and tie rotation. Guest timing, wakeups and VM exits were not measured.

### Native KVM read-only registration control

On Arch, run the following with disposable signed inputs and their independently
selected test public keys.

    mrml-kvm-run --observe-readonly-kvm-views KERNEL.mrp PACKAGE.public MINIMUM_VERSION SYSTEM.mrs SYSTEM_RELEASE.public

The existing artifact verifier checks the package, its signer, the minimum
version, the signed system release and its exact kernel package membership.
The launcher hashes the verified system release file and the decoded kernel
bundle with SHA3-512. An empty VM receives one 4096-byte monitor observation
page at GPA 0x100000 containing these digests. The monitor checks the KVM
read-only-memory, SMM and multiple-address-space capabilities, then registers
the identical userspace backing, GPA, size and read-only flags into slot zero
of address spaces zero and one on the same VM fd. Either registration can
fail. The VM is destroyed before the backing goes out of scope in every case.
No vCPU or device is created. This result proves registration acceptance only.

For a production comparison, the QEMU/OVMF and native lanes need the same
installed release manifest identity, exact signed kernel package and inner
PE measurement, and the measured enrolled loader that admitted it. Report
which byte sequence each digest covers. A system-release digest and a decoded
bundle digest alone do not establish the inner PE measurement or loader entry.
Each monitor must independently bind the measured endpoint and its relocated
IDT VA to the actual frame under the stopped BSP's current root, and record
the VM incarnation, registration generations in both address spaces, exact
backing range, permissions and absence of writable aliases. Firmware, SMM
and device-writer exclusion must survive the entire interval. A new VM's
observation page cannot authorize that transition or a supervisor start.

#### Enrolled KVM entry control and descriptor identity

At public base b3b3965333bc070d0a95bbb59577d73e1445097d the enrolled
native fixture and the endpoint-bearing test kernel are distinct images.
For the enrolled fixture, the SHA-256 of the media is
c78bc26801e1361c4dd02f57f6d97b27fd34a928ba83fe2ebf7e4360c82d6227.
Its recorded PCR4 EFI application measurement is
6ac37ec230500ca5fa13e9eed9dae660c84458720b9ac3a4fb59294ece7ad8c5.
The release manifest file has SHA3-512
0f4cf8708572ce5823a586db864ef70229b28097ae2ce2f19880f503edf88f97760e3657b760610bc4d00f27c1364a572d4e54db68ae8f5e8c2bb28c32d8e59e.
The retained kernel PE occurs exactly once inside the signed kernel artifact;
its SHA-256 is a25f0024ac6a4702527446756a2b77e7269f6351c4238528e996f29441293f66.
The PE section headers contain neither .mrmlidt nor .idtpage.

The archived enrolled run reached the relocated trampoline and the verified
PUSH R14 debug exit, with 34 replayed events, 12 protected kernel text pages,
and six unchanged remapper frames. Those six frames belong to the remapper.
The stop was terminal; the trace supplies no IDT frame or two-bank slot
custody for that frame. The endpoint-bearing PE has SHA-256
140971357eea7f81dab2adce215ba6abae532d9a21ef22e207b4c7ad670b7ffa
and contains both descriptor sections. Its layout cannot identify the IDT of
the enrolled PE. Public main also lacks the measured loader stop dispatcher.
A positive comparison requires an enrolled release bound to an independently
verified descriptor layout and a live monitor that borrows the corresponding
two-bank backing through that same stopped execution. No open or close request
is needed to establish this read-only observation.

#### Signed kernel entry snapshot comparison

The read-only consumer VerifiedRelease::check_kernel_entry_snapshot takes
an independently verified release and its signed inner kernel artifact.
It compares the manifest SHA3-512 and inner PE SHA3-512 with the observation,
materializes the signed PE at the supplied kernel placement in private
verifier memory, resolves the entry byte to its VA and GPA, and compares
every byte of the corresponding relocated page. The entry must lie in the
file-backed logical extent of an RX section. Its return value carries no
permission or stop token.

The native dispatcher needs the following producers in order:

1. Admit the manifest from the installed release journal and verify the
   enrolled loader measurement against the firmware event log and TPM replay.
   Pass the exact signed kernel artifact to the release verifier.
2. Retain exclusive ownership of the same stopped VM and BSP at the measured
   loader transfer. Bind the handoff placement, current root, transfer target,
   translated entry GPA and readback to this stop. Collect the full page
   from its verified backing; never use the PE reconstruction as readback.
3. Compare the snapshot while holding those borrows. Independently exclude
   CPU, SMM and device writers and retain the current slot generations before
   claiming stable backing. Prove first fetch separately. Descriptor-page
   identification additionally requires an authenticated layout in this
   same release.

The earlier loader transfer and first-fetch proofs are in native checkpoints
d80fdd44d5091eaa4eadc1c8ac43b98435f9cc75 and
bad5d7e876011f91ce0fbb69f5d5f259fb6dcc7b. They depend on the firmware
dispatcher and protected backing for a live VM. The comparison alone can
be tested on public main without importing that dispatcher.

#### Read-only KVM firmware first-stop collection

PreparedKvmFirmware::first_output_stop borrows the specific monitor-owned
firmware probe after its first successful KVM_RUN returns a PIO output.
The borrow retains that VM and its sole BSP while the consumer reads the exit,
register snapshot and fixed reset-vector page. Any further run attempt retires
the observation before KVM is called, including an attempt that fails. The
readback checks the owned, guest-read-only firmware mapping and its exact
range. Neither PIO contents nor the saved RIP select the backing. An exit
RIP can describe post-instruction state.

The existing disposable reset-vector control uses OUT followed by HLT. Two
VMs can produce the same exit while holding different page contents. The
test checks the full page from each owner and rejects access before the first
run and after a subsequent run. Set MRML_REQUIRE_KVM_RESET_CONTROL=1 with
the Arch KVM package test to require the backend to be available.

This observation is scoped to the firmware probe's first output exit and
normal address space. It does not supply KernelEntryObservation to the
release verifier. The measured transfer still needs an enrolled-loader
dispatcher that owns the VM and BSP on the actual kernel-transfer exit,
validates firmware/TPM and installed release evidence, and obtains the
translated entry GPA and immutable two-bank backing during that same stop.
The reference PE reconstruction and guest output cannot supply that readback.

#### Protected OVMF variable flash prerequisite on native KVM

At 918ff3e8, PreparedKvmFirmware maps ordinary RAM from zero through
64 MiB and places guest-read-only firmware CODE below 4 GiB. The old
56f6031e implementation instead reserves the top 8 MiB of low RAM for
TSEG before registering ordinary RAM. It also reserves a separate legacy
SMRAM aperture. Adding a flash byte array to the public firmware probe
cannot give the SMM handler privately owned code, stack, or data.

The first board dependency is a disjoint low-RAM map with an SMM-bank
TSEG slot and enforced normal-bank open, close and irreversible lock
transitions on the same VM. The stock OVMF path needs the guest-visible
Q35 SMRAM configuration backed by those transitions and SMI delivery to
that BSP. See native checkpoints 4e995796 (protected mapping),
dc332f06 (chipset configuration) and 3e4ffa3c (guest APM SMI delivery).
Only then can a firmware runner connect a private variable-flash aperture
to that VM: the prior fixed VARS range is [0xffc00000, 0xffc84000), with
CODE starting at 0xffc84000. Each command phase needs an outstanding MMIO
exit of the correct address, direction and width, and the KVM-reported
SMM flag from that same stopped vCPU. Ordinary writes must terminate
without programming, erasing, or completing a successful command.

The earlier native --verify-flash-aperture control ran against disposable
copies of stock secure CODE and the empty authenticated-store template.
It verified SMM program/readback and erase/readback, then refused a normal
program attempt after RSM. The files matched their pinned hashes before
and after. This control uses a diagnostic SMM handler. Stock OVMF's
authenticated variable service and the kernel's Secure Boot policy are
separate observations; neither can be inferred from the SMM flag alone.

The native control binary had SHA-256
9d3945e3a57fc991e3665fcc6d7048b977256896abaeeab0237a7d176879e1c6.
Separately, public main's usb test-normal-boot-policy command used a
disposable signed kernel and empty OVMF VARS on QEMU TCG. Its trace reached
MRML:BOOT:IDT:CHECKED and then MRML:BOOT:POLICY:SECURE-BOOT. The same-VM
native stock-OVMF variable-service and unenrolled refusal remain unverified.

#### Closed TSEG reservation in the native firmware probe

The 64 MiB firmware probe reserves GPA 0x03800000 through 0x03ffffff
before creating its BSP. KVM must report SMM, at least two address spaces
and read-only slot support. SMM address space 1 receives an 8 MiB private
backing in slot 4 with KVM_MEM_READONLY. Ordinary RAM ends at 0x03800000,
exclusive. This VM refuses subsequent registrations overlapping the reserved
GPA range, aliasing its userspace backing, or replacing its SMM slot. The
backing is held until VM teardown. The firmware reset page remains separately
mapped at the top of the 32-bit address space.

This is the permanently closed initial layout. A firmware-visible Q35 SMRAM
lifecycle, legacy SMRAM, SMI delivery and authenticated variable services
remain separate dependencies. The reservation exposes no guest configuration
register or command.
