# GPU oracle and native-driver bring-up

**Status: PLANNED.** Native NVIDIA Blackwell is GPU priority 2 after the
VirtualGPU completion gate. AMD and Intel remain first-class later targets.

## Linux oracle

Linux with existing vendor drivers is a behavioral/reference environment, not
the native MRML driver and not production replay architecture. Controlled tools
may generate workloads, capture normalized events, compare backends, and store
machine-readable reproducible differences for adversarial review. Captures are
untrusted evidence, never authoritative packets to replay blindly.

Record workload, API calls, normalized resources/synchronization, model,
firmware/GSP, driver, tool/compiler versions, hashes, provenance, and results.
Never copy proprietary code, firmware, disassembly prose, or implementation
source. Do not claim clean-room status without a defined and followed process.
Conceptual `mrml-gpu-oracle`, `mrml-gpu-trace`, and `mrml-gpu-diff` tools are
development-only and not production runtime dependencies.

## Blackwell

Every Blackwell-driven portable-API expansion records the exact hardware need,
portable semantic case, alternatives, backend-private option, and measured
performance. Device descriptors, packets, firmware state, synchronization, and
layouts remain private unless genuinely cross-vendor.

Target exact GPU, PCI identity, firmware/GSP, and protocol generation; do not
generalize one observation to all NVIDIA hardware. Support multiple explicitly
recognized versions and fail closed on unknown incompatible generations. Vendor
firmware is an explicit TCB input, not proof of correctness.

Bring-up follows GPU-0 transfer, GPU-1 desktop, GPU-2 compute, GPU-3 matrix,
GPU-4 advanced graphics, GPU-5 media, GPU-6 fabric. Early CLI/conformance probes
cover enumerate, allocate, fill/copy, timeline, tiny compute/checksum, render
target, compositor rectangle, and presentation without waiting for a full GUI.

The initial physical gate admits the device; isolates domain memory through exact
GPU/IOMMU mappings; transfers; runs a memory-safe MRML compute kernel; synchronizes
timelines; renders a basic surface; detects/resets loss; invalidates generations;
proves cross-domain denial; and passes common conformance on real Blackwell.
This is more important than CUDA compatibility and does not require advanced
media/ray/fabric features.

Later milestones measure native matrix acceleration and compositor performance,
including throughput, latency, bandwidth, power where available, compile time,
and submission overhead. Blackwell then hosts the already-proven VirtualGPU
protocol; it does not gain a special guest ABI. Hardware-specific requirements
remain backend-private or `nvidia.*` unless genuinely portable.

AMD and Intel implement the same object/security/conformance model without
NVIDIA assumptions about subgroup, matrix, queues, memory, or synchronization.
Optimized cross-vendor libraries target stable MRML tensor/compute primitives;
Python/framework bindings are not the GPU ABI.

Patent review: `TRIGGERED`; see
[`../patents/REVIEW_LOG.md`](../patents/REVIEW_LOG.md).

## Extract matching NVIDIA firmware on Windows

A builder can use the native Windows `mrml.exe` to extract the matching GSP files for private use. Download **NVIDIA-Linux-x86_64-620.73.04.run** (the full x86-64 package) and choose a new destination in an existing private local directory. The inbox Windows `tar.exe` must support Zstandard. The command works outside the MRML checkout and requires no elevation, WSL, Linux installer execution, network access or GPU. [Official installer and checksum](https://download.nvidia.com/XFree86/Linux-x86_64/620.73.04/) · [Matching open driver source](https://github.com/NVIDIA/open-gpu-kernel-modules/commit/a4b95f6a2db0bba10ccaccef79190a3c18dcf14a)

```powershell
mrml.exe firmware extract-nvidia "$env:USERPROFILE\Downloads\NVIDIA-Linux-x86_64-620.73.04.run" "$env:LOCALAPPDATA\MRML-GSP-620.73.04"
```

The CLI pins the entire 549,727,763-byte installer to SHA-256 `b5f2e2d5da8435b32539304015b89bf7eb22fe0aec8cd6905b7a6e8a9f9b8f1b` from NVIDIA's separately published HTTPS checksum. The check establishes equality with that pinned release. Publisher provenance relies on the HTTPS release source and the reviewed MRML pin. No detached vendor signature is asserted. Other releases and the no-compat32 package require separate review. [NVIDIA SHA-256](https://download.nvidia.com/XFree86/Linux-x86_64/620.73.04/NVIDIA-Linux-x86_64-620.73.04.run.sha256sum)

MRML hashes one immutable in-memory snapshot and reads its reviewed Zstandard frame at byte 160,500. It bounds the window to 128 MiB, the expanded archive to 15,000 blocks of at most 128 KiB each, and the selected tar stream to 103,669,760 bytes (allowlisted sizes, USTAR headers, and record padding). The reviewed installer has 14,842 blocks. MRML passes the payload through pipes to the system archive reader, asks for five fixed members and validates the resulting regular USTAR entries, names, sizes and hashes in Rust. No archive member controls an output path. Budget for the installer snapshot plus decoder and output memory. Existing destinations, network paths and reparse points are refused. The builder must control the destination parent throughout extraction. MRML creates new files in a sibling staging directory and publishes them together with a no-replace rename.

| Local output | Source member | Bytes | SHA-256 measured from the verified installer |
| --- | --- | ---: | --- |
| `gsp_ga10x.bin` | `firmware/gsp_ga10x.bin` | 18,278,552 | `db14c665049472a75bc2f1f1ba8f96345da76188aa9debc287c694445a3f19f2` |
| `gsp_tu10x.bin` | `firmware/gsp_tu10x.bin` | 16,700,304 | `29e794f2826c441390a24d92b65476e18000e256a036b075a98b14002fc4693d` |
| `ucodes_ga10x.bin` | `firmware/ucodes_ga10x.bin` | 56,128,512 | `bbd68cb1b51f074e2d91107ed3dd10e813bbeadc6947859690f92331625cf58c` |
| `ucodes_tu10x.bin` | `firmware/ucodes_tu10x.bin` | 12,532,480 | `ea49202bbab8edd513d532d6b6c5ca1d88475311fb224e0ac9bdba61035060b5` |
| `LICENSE` | `LICENSE` | 22,653 | `c692fb14ad4f499c6aee1b9e144e6905148c420e6225b17cb2937366c1e507ad` |

The full installer contains 1,226 archive entries. The four regular files under `firmware/` above are also the four entries of type `FIRMWARE` in its `.manifest`. Each supported family uses one runtime and its corresponding microcode. TU10x, TU11x and GA100 select the `tu10x` pair. GA10x, AD10x, GH100, GB10x/GB10y, GB20x/GB20y and GR10x select the `ga10x` pair. That includes GB20x for Blackwell bring-up. [Pinned driver family selection](https://github.com/NVIDIA/open-gpu-kernel-modules/blob/a4b95f6a2db0bba10ccaccef79190a3c18dcf14a/kernel-open/common/inc/nv-firmware.h#L95-L151)

For the discrete Linux GSP client path, `RmFetchGspRmImages` requests both files and checks both handles. Without both, it either returns an error or selects a separately permitted monolithic fallback. Optional `gsp_log_*.bin` dictionaries are requested only when log decoding is compiled and firmware logs are enabled. Their absence is nonfatal, and this installer ships neither dictionary. Other boot material can be compiled into the vendor driver, for example the generated GB202 FMC descriptor. That descriptor has no standalone firmware member in this installer. Its presence in vendor source does not supply an MRML initialization path. [Loader](https://github.com/NVIDIA/open-gpu-kernel-modules/blob/a4b95f6a2db0bba10ccaccef79190a3c18dcf14a/src/nvidia/arch/nvalloc/unix/src/osinit.c#L1979-L2037) · [Linux firmware request](https://github.com/NVIDIA/open-gpu-kernel-modules/blob/a4b95f6a2db0bba10ccaccef79190a3c18dcf14a/kernel-open/nvidia/nv.c#L4311-L4335) · [GB202 descriptor](https://github.com/NVIDIA/open-gpu-kernel-modules/blob/a4b95f6a2db0bba10ccaccef79190a3c18dcf14a/src/nvidia/generated/g_bindata_kgspGetBinArchiveConcatenatedFMCDesc_GB202.c#L33-L46)

`PROVENANCE.txt` records the release, source, checksum URL, installer digest and per-member hashes. These files stay under the builder's control and the original license travels with them. Extraction leaves the build graph, installation, firmware loading and display ownership unchanged. MRML's physical driver still needs a verified platform grant and hardware bring-up. A redistribution grant for these files in CC0 MRML remains unconfirmed. [NVIDIA GSP documentation](https://download.nvidia.com/XFree86/Linux-x86_64/620.73.04/README/gsp.html) · [Release license](https://download.nvidia.com/XFree86/Linux-x86_64/620.73.04/license.txt)

Native Windows verification used the genuine release and inbox bsdtar 3.8.9 with libzstd 1.5.7. The native CLI saved all four firmware files and the license. Independent hashing of those five output files matched the hashes measured directly from the verified installer. A wrong-sized input and a same-length harmless input with the wrong digest both left the requested directory absent. The ordinary `mrml test org.mrml.tool.build --target windows --release` entry point includes an inert synthetic wrapper and tests for archive bounds, member validation, reserved paths and no-overwrite publication. All 176 Windows package tests passed. The fixtures also exercise omission, duplication and corruption of each microcode companion. An output made by the original two-firmware-file extractor needs a fresh destination when rerunning the complete extraction.

### Check the RTX 5070 Ti driver input offline

After extracting the complete package, run the Windows CLI on the existing private directory:

```powershell
mrml.exe firmware check-nvidia-pair rtx-5070-ti "$env:LOCALAPPDATA\MRML-GSP-620.73.04"
```

The target name selects the desktop display candidate recorded by `BlackwellCandidate::from_inventory` at display checkpoint `882a2203399c` (vendor `10de`, device `2c05`, class `030000`). Selection here is an operator-supplied offline target; the command performs no PCI discovery. For that target it requires the `ga10x` runtime and microcode listed above. The consumer checks the exact extractor provenance record against the compiled release metadata, then reads the two pinned filenames into owned snapshots and verifies their lengths and SHA-256 hashes. An absent, renamed, cross-family, or changed member fails. Other package files can coexist in the directory. Only the selected pair's bytes are verified by this command. A copied provenance record alone cannot establish who created the directory.

The self-built Windows CLI accepted the already-extracted 18,278,552-byte runtime and 56,128,512-byte microcode and rejected the earlier incomplete extraction at the provenance check. All 178 tests passed through `mrml test org.mrml.tool.build --target windows --release`, including synthetic cases for a missing member, renamed other-family microcode, same-size altered bytes, an altered record and an unsupported target.

### Synthetic driver-service delivery

The same Windows command transfers the verified provenance bytes and both owned images to a fresh receiver thread over a one-message bounded channel. The first message identifies the candidate by vendor, device and class and carries the extractor manifest. The receiver compares it to its own expected target and canonical release record. It then checks each role, byte count and SHA-256 against its own release pins. The sender moves the snapshots across the channel, so the receiver never reopens a pathname. A handoff succeeds only after the runtime, microcode, explicit commit and end of this delivery. Any rejection discards that receiver's partial input. On success, the receiver releases its temporary images and returns the two accepted byte counts. The acknowledgement conveys no device authority.

The self-built Windows CLI acknowledged the existing local 620.73.04 manifest, 18,278,552-byte runtime and 56,128,512-byte microcode. All 180 Windows package tests passed. Synthetic cases cover a wrong target or manifest, missing, swapped, altered, duplicate or trailing input, and a successful fresh delivery after rejection.

This transport fixture runs in the Windows host process and ends before device registration. Delivering an authenticated firmware buffer to an admitted driver microVM, proving the complete platform lease and containment, initializing the GPU, and presenting a verified first frame remain separate requirements for physical display ownership.

### Signed device-free receiver in hosted KVM

The opt-in `mrml-nvidia-firmware-probe` diagnostic runs the same target, manifest, size and SHA-256 checks as the Windows receiver inside a disposable guest. Its read-only profile pins a synthetic manifest for the desktop candidate and two three-byte test images. The signed guest accepts at most 128 bytes through fixed intercepted port reads into private memory. It requires the target, exact record, both ordered images, a final commit and end of frame before returning `PAIR`. Each delivery gets one guest. The monitor checks that the admitted route is live before each entry, consumes only the expected port exits and retires the route at teardown. The diagnostic has no projected PCI resources, DMA, interrupts, shared mailbox or firmware loader.

The Linux KVM release test ran in Arch WSL on the pinned Oracle 5. Ten separate guest deliveries covered a wrong candidate, changed record, swapped images, modified companion, absent companion, missing commit, trailing data, oversized frame, sender disconnect while waiting for data and a complete fresh pair. Only the last produced `PAIR`. A control using the same signed image with an unrelated disposable public root stopped at `Signature(UntrustedPublicKey)` before guest preparation. The ordinary Linux KVM suite passed 25 tests and listed 17 opt-in tests as ignored. The signed receiver and existing signed graphics queue tests each passed when run explicitly. The Windows build-tool suite passed 180 tests.

To repeat from the checkout, use an empty private directory for `MRML_NVIDIA_RECEIVER_PROFILE` and the installed pinned compiler. Set `MRML_NVIDIA_RECEIVER_PE` to `target/mrml-native/mrml_native-x86_64-unknown-uefi/release/mrml-nvidia-firmware-probe.efi`. Run the following with Linux KVM available.

```sh
mrml build org.mrml.service.graphics --target native --release
mrml build org.mrml.tool.sign --target linux --release
mrml test org.mrml.system.vmm-kvm --target linux --release
target/mrml-native/linux/release/mrml-sign keygen "$MRML_NVIDIA_RECEIVER_PROFILE/receiver.private" "$MRML_NVIDIA_RECEIVER_PROFILE/receiver.public"
target/mrml-native/linux/release/mrml-sign sign-bundle vm 1 "$MRML_NVIDIA_RECEIVER_PE" "$MRML_NVIDIA_RECEIVER_PROFILE/receiver.private" "$MRML_NVIDIA_RECEIVER_PROFILE/receiver.signed"
target/mrml-native/linux/release/mrml_kvm_tests --ignored --exact native::launch::tests::firmware_receiver::signed_guest_checks_manifest_and_both_roles
```

The Windows command still uses its local receiver thread. The production driver needs a release-admitted native microVM endpoint and bounded delivery of the full user-supplied images under its release pins. Hardware activation also requires the verified exclusive requester/reset group, DMA and interrupt containment, successful device initialization and a verified replacement frame before GOP handoff. This diagnostic leaves those gates closed.

### Full-size delivery and the native provider contract

The signed KVM diagnostic also accepts a stream of 18,278,552 synthetic runtime bytes followed by 56,128,512 synthetic companion bytes. The monitor generates each block locally and copies every byte into the stopped guest. The guest checks the candidate and synthetic manifest, checks each announced role and length against the expected offset, hashes both images against independent synthetic pins, and acknowledges one explicit commit. The per-image verifier also runs inside the Windows hosted receiver. A failed or incomplete stream cannot finish successfully. Neither verifier retains an uploadable firmware object.

The diagnostic reuses a single private 16 KiB data window in the signed receiver PE. Before copying, the monitor binds that PE to the verified image digest, resolves the unique initialized writable and non-executable section, and checks all four page translations. It writes only at a bounded input exit while the sole vCPU is stopped and its route is live. The guest reads the window in 256-byte slices and holds no full-image buffer. Delivery consumes 1,116 runtime chunks and 3,426 companion chunks. The guest supplies no destination address to the monitor.

Run the preceding signed-image procedure with the current probe, then run this second test from the same environment:

```sh
target/mrml-native/linux/release/mrml_kvm_tests --ignored --exact native::launch::tests::firmware_stream::full_size_streams_are_bounded_and_die_with_the_guest
```

The fixture covers a wrong manifest, oversized or short chunk, wrong role, interruption after one chunk, repeated runtime chunk, changed final companion byte, extra submission in place of commit, and a complete fresh delivery. Re-admission checks that the retired route stays invalid even when the domain identifier is reused. On Arch WSL with the pinned Oracle 5, both signed receiver tests passed explicitly. The ordinary Linux KVM suite passed 25 tests and listed 18 opt-in tests as ignored. The Windows build-tool suite passed all 181 tests.

**Native integration dependency.** In this checkout, `org.mrml.service.graphics` declares `unsupported-blocker` and provides only `org.mrml.interface.graphics.render`. The native VMM snapshot examined at `eb61f5fd989d` has no graphics firmware service or matching interface in its service and interface trees. The existing diagnostic mailbox belongs exclusively to hosted KVM.

The native provider must supply a release-admitted receiver image and versioned firmware-input endpoint, bind the authorized sender and live receiver generation to one delivery, and enforce the receiver's byte quota and copy bounds. A restart, withdrawal or failed copy must retire that delivery before any further reads or receipt. The driver must independently check the canonical release manifest, exact role lengths and vendor release hashes, and bind the verified bytes to immutable, quota-backed staging before an eventual upload. The synthetic manifest and pins in this probe are diagnostic-only. Production acceptance still requires the above checks on the ordinary native service path. Hardware leases and GOP ownership are separate.

### Release-bound firmware receiver contract

The standalone ConfigService host test exercises the graphics receiver with a disposable signed SystemRelease and two separately signed synthetic service images. ConfigService owns the release inventory and prepares both routes. The test resolves a fixture-only firmware input interface from the selected catalog, checks both image identities against the complete package-to-domain assignment, and binds the display route to the component handoff. The kernel supplies the task identities, capabilities, IPC inbox and route liveness checks. The fixture selects the activated generation and associates tasks with the routes locally. Neither service image executes.

Each delivery uses one dedicated receiver inbox, a fresh signal object and at most one pending message. The receiver checks the kernel-reported sender and sequence, the selected target and manifest, both image pins and an explicit commit. Withdrawing the sender, the receiver or the signal after queuing the commit suppresses the receipt. The test cancels queued work before reusing the inbox. Retired routes and the old signal stay invalid across re-admission. The firmware bodies are the three-byte strings `abc` and `123`; no firmware file is opened.

The source baseline was signed public main `cf797bfa72195bb514994a6bcde22d3ee732c776`, including the full-size diagnostic at `1da3b808067447fe8c128e4dd4da4a2b2afb15ab`. Both Windows and Arch WSL used Oracle 5 `df75c16c97e310baa8accd9e056daa44cc2450c2`. The ordinary test commands from the checkout are:

```text
mrml test org.mrml.service.config --target windows --release
mrml test org.mrml.service.config --target linux --release
```

Each suite passed 61 tests. This checkpoint verifies hosted authorization and delivery lifecycle. The separate signed KVM diagnostic above provides the full-size stream evidence.

**Handoff to the native supervisor owner.** ConfigService’s `BootTotalAdmission` and the kernel’s component launch transaction remain the source of authority. The graphics manifest on the baseline still lists only the render interface. The inspected native snapshot `19a3ac2c9a4a3ee0bcd392eba9f8703423493424` has no graphics firmware endpoint. The native owner must supply the canonical interface and sender assignment, bind the verified images to actual admitted microVMs and provision the per-launch transport. That transport must enforce byte quotas, recheck the current grant at commit, cancel outstanding input before reuse, and retain verified bytes in immutable, quota-backed staging before any upload. The fixture interface name, signal objects, signing keys and task associations are test-local. Display registration, device containment and GOP replacement remain separately gated.

### Hosted full-mode readback

A hosted caller that needs both publication and full-frame readback can preflight its proposed buffer views with `mrml_compositor::FullModeSurfacePlan::new(selected, source, source_bytes, output, output_bytes)`. Supply validated framebuffer layouts and the lengths of the two proposed views in bytes. Full-frame comparison requires equal visible dimensions and exact declared view lengths. Each layout retains its own pitch, channel order, row padding and allocation tail. For a larger arena the caller can explicitly select the exact view it owns. A smaller source can still be drawn by the ordinary top-left projection, but does not cover the full output.

The plan binds the selected output object and generation. Its `publish_for_readback` operation rechecks the live admitted route, control grant, selected output and actual view lengths. It captures the source once, copies visible pixels into the private output and returns a one-use comparison against that same snapshot. The caller supplies the observed bytes to `matches`. The plan grants no access to a backing allocation and supplies no installed completion. Existing projections and their callers retain their current behavior.

Desktop `--check` publishes the fenced private capture and passes the resulting sample to the full-frame reporter. The requested frame, current virtual output (including layout), and reader selection must agree before the first write. An optional region comparison uses the same immutable fenced bytes. Ordinary window publication keeps its existing path. The report measures a local pixel comparison. Installed submission remains unobserved.

On the first frame, a successful regional check still reports the complete selected layout with `last local match none` and `awaiting comparison`. Only the subsequent full-frame comparison records frame 1 as the last local match. Both lines report `installed submission unobserved`. The revision fence acknowledges a desktop render; installed presentation requires a separate completion from the output owner.

The compositor’s `presentation::full_mode_capture_layout` derives an unscaled capture layout from a surface binding returned by `current_attachment` and the owner’s selected output identity and mode. It requires the same output object and generation and the same physical width and height. The source keeps its own packing, allocation length and pitch. Graphics pitch counts bytes and must convert exactly to the framebuffer layout’s four-byte pixels. A valid nine-byte row pitch is unsupported on this path. The normal framebuffer constructor checks all pitched rows fit, including the last row. For example, a 2 × 2 source with 12-byte rows and a 29-byte allocation retains its two padded rows and five spare bytes even when the output uses tightly packed rows.

This plan describes storage geometry for a full-frame RGB comparison. The existing compositor handles channel order and normalizes the reserved byte during publication and comparison. The plan neither composites transparency nor establishes backing, continued grant validity, first-frame completion or installed ownership. GOP remains the owner until the installed presenter verifies its separate custody and completion requirements.

For an admitted surface, `presentation::prepare_attachment_readback` derives the source layout and passes the binding to the owner's capture callback. The prepared comparison still requires the exact selected output generation, mode and full allocation lengths. `matches` compares the full visible frame by default. A caller can instead consume its sample with `matches_region`, supplying nonempty half-open column and row ranges in visible pixels. Each buffer uses its own pitch and packing. Padding and allocation tails are outside the region.

A regional match answers only the regional question. An unsupported region returns an error, and a visible difference returns false. Neither result updates the hosted reader's last verified full-frame match. The operation uses immutable private snapshots and supplies no installed presentation evidence.

The compositor can compare a stable capture from an admitted route with a second immutable snapshot supplied by the output owner. Preparation checks the exact output control grant, generation and visible dimensions before capture. The one-use comparison requires the same output identity and layout, including pitch, pixel format and allocation length. It compares every visible pixel in output byte order, including its normalized reserved byte. Pitch padding and spare allocation bytes are outside the image.

The hosted fixture uses Rust arrays for both snapshots. A match gives the caller no output capability or evidence of a hardware present. GOP remains the display owner. The installed Launcher must still bind the admitted driver activation to exclusive device custody and independently observed first-frame completion before a physical handoff.

### Interpreting an output generation change

A prepared readback retains the selected `DisplayOutputIdentity` (output object and generation), the source and destination `FramebufferLayout`, and the immutable bytes returned by the caller-supplied capture callback for the admitted endpoint. Its one-use `matches` operation checks the caller’s current output identity and full destination layout before comparing visible pixels. The output owner supplies the current selection on each call. Readback neither advances the generation nor polls the owner for changes.

A hosted control supplies three successive selections for one output object. The first two select the same mode and the third changes its geometry at the same allocation length. All three complete captures contain identical bytes. A prior comparison reports `StaleOutput` against the successor selection. While the fixture reports no current capture, preparation and publication return `CaptureUnavailable`, even with a full previous image still in private memory. A capture supplied for the current selection can be published to a private buffer and compared there.

The [hosted diagnostic](../../packages/services/compositor/src/hosted_readout.rs) reports the current selection and the last local match separately. Each identifies an output object, generation and layout. After a mode change, the new selection can report `CaptureUnavailable` while the last local match still names the previous mode. Only a successful comparison updates that history. The reported comparison and last local match each name the local frame supplied by the hosted repaint producer. A delayed comparison leaves the current report intact when its request or prepared sample belongs to an earlier selection. A successor can therefore remain awaiting its first local match, or retain a match it has already made. Within a selection, the producer numbers each new paint in increasing order and binds that number to its readback before delivery. An older frame cannot overwrite a newer comparison. A reread of the same frame can report a new comparison. An output generation can start its own frame numbering. These numbers describe private test images and convey no installed submission or completion evidence.

The hosted report prints the current selection and comparison, the last local match, and the installed-submission status. For example, if output 3 generation 7 last matched paint 40, selecting output 4 generation 8 reports the new layout as awaiting comparison and keeps the earlier match as history. Once paint 2 on the replacement matches, both identifiers name 4@8 and frame 2. Later comparisons for 3@7 frame 40 and 4@8 frame 1 leave that report intact. Frame numbers are local to a selection. The final field stays `installed submission unobserved` throughout.

The hosted desktop can also check a region:

```text
mrml-desktop-vmm SIGNED_VM INDEPENDENT_PUBLIC_KEY --check --check-region 1 0 2 1
```

For an explicit headless retirement check, append `--check-retire` to `--check` and omit `--screen` and `--reader`. After the normal checks succeed, the desktop clears the exact host allocation returned for its second compared frame. The final line gives the byte count, shows `selected none`, and identifies that frame as the last local match. A request bound to an earlier selection leaves the newer buffer intact. The cleanup applies only to the supplied private buffer. GOP retains display ownership and installed submission remains unobserved.

The coordinates are left, top, right and bottom in visible pixels; right and bottom are exclusive. This example checks the second pixel in the first row. Omit `--check-region` for the usual full-frame check. Each regional line identifies the requested local frame, original capture output and generation, source dimensions, byte pitch, packing and allocation length. The trailing full-frame report describes the state before that regional observation. A match in the region can be followed by a full-frame difference and a failed check. An unsupported rectangle reports an error. A retired output or obsolete paint cannot supply a current regional match.

With this option the desktop prepares two one-use comparisons of the same immutable private capture. Only the independent full comparison can update the last full-frame match. The desktop obtains its source layout directly from its existing route. An admitted surface instead supplies the same readback type via `prepare_attachment_readback`. The hosted test `presentation::tests::hosted_check_region_reports_source_and_preserves_full_frame_history` exercises the option coordinates and reporter with owned buffers, including output replacement. GOP retains installed ownership and physical scanout remains unverified.

The [gated boot diagnostic](../../packages/system/bootloader/src/vmx_kernel_guest.rs) uses boot-local generation 1 when it paints the GOP framebuffer. GOP remains the display owner. The hosted capture callback supplies only bytes. To report a presented frame, the installed output owner must match backend completion to the pending submission and final buffer for the same activation, device lease, selected output generation and layout.

Patent review: NOT_TRIGGERED. The host utility combines the existing SHA-256 implementation, the OS archive reader and ordinary filesystem publication. [Review log](../patents/REVIEW_LOG.md)
