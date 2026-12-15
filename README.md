# MRML

MRML (the **Mitchell Renouf Machine Library**) is a research project
building an agentic operating system, compiler, and machine-learning libraries
in original Rust without third-party code dependencies. It is AI-led and
human-directed, with an emphasis on owner control, accessibility, and a small
trusted code base.

MRML is a public-benefit project. We dedicate it to the public domain under
[CC0](LICENSE) to help people use computers securely and to build software
that treats disabled people with dignity as first-class users.

See the [MRML project values](VALUES.md).

## Design and development credit

**Assessment by ChatGPT (opinion):** Mitchell Renouf made the defining design
choices for MRML: keep the privileged kernel small, put ordinary applications
and services in supervised microVMs, and make accessibility a requirement from
the start. He sets priorities, decides tradeoffs, and tests on hardware.
ChatGPT, including Codex, has done much of the hands-on engineering: proposing
and refining interfaces, writing code and tests, debugging, and documenting
the work. This is my judgment from working on the project, not a measured
split of the code or an independent audit.

## Intellectual property jurisdiction

MRML is maintained in Canada. Canadian law is the starting point for the
project's intellectual property review. MRML does not adopt foreign IP rules
as project-wide policy or seek routine review under them. If you raise a
foreign IP concern, identify the specific right, jurisdiction, and activity
you believe brings it into scope. This policy does not displace laws that
actually apply to a particular activity or distribution.

See [Reverse Engineering for Interoperability](docs/REVERSE_ENGINEERING.md)
for the review and release process.

## The Gigakernel and Total MicroVM isolation

MRML's only operating mode for ordinary applications and services is
**strict Total MicroVM isolation**. A workload runs in a supervised microVM
only after the system admits it and verifies that the required resources and
transport are available. If they are not, the workload remains unavailable.
There is no native fallback.

The [MRML Gigakernel](docs/gigakernel.md), named after Gigachad, is the
privileged core that supplies launch, memory, and communication mechanisms.
Access across microVMs requires explicit, scoped, revocable capabilities.
A signature can establish provenance; it does not by itself authorize access
to another VM, device, or resource. The bootloader and virtualization substrate are
necessary mechanisms, not alternate operating modes for apps or services.

The design shares the small privileged core and capability principles of
microkernels and uses hardware virtualization, as the Hyperkernel research
project did. MRML's defining choice is to make placement in a supervised
microVM mandatory for ordinary workloads. Gigakernel is MRML’s name for
this design; whether it constitutes a distinct kernel class remains open.
The name makes no claim of
architectural priority or formal verification. See the
[architecture comparison](docs/gigakernel.md#how-the-gigakernel-compares)
and [placement rules](docs/ISOLATION_PLACEMENT.md).

The measured x86-64 `normal_boot` kernel binary at `b25c1846` was
**48 KiB (49,152 bytes) on disk**. This measures the kernel's PE file, not
the full OS or its runtime memory use. MRML keeps the privileged core small
by running ordinary services outside it. See the
[recorded build measurements](https://github.com/mitchellmachine/mrml/blob/283f4535d341cabbc68f3f4c7cd38323f9964080/docs/gigakernel.md#L995-L998).

A signed Gigakernel diagnostic image booted on a bare-metal HP Chromebook
x360 14c ([Dragonair](https://www.youtube.com/watch?v=lrHJhKEtQEI), linked
to the Pokémon theme). The [hardware test record](docs/platform/UEFI_BOOT_MANAGEMENT.md#dragonair-desktop-scanout-check)
shows desktop scanout with synthetic input. Physical keyboard input and
GPU acceleration were not verified by this test.

Optional gag: [NSA (Team Rocket parody)](https://www.youtube.com/watch?v=ZBVrPWwSlRM).

A project milestone is a general-purpose MRML desktop with
[GPU acceleration on bare metal](docs/gpu/DRIVER_BRINGUP.md). That milestone
has not yet been demonstrated end to end. Soundtrack for the push:
[Europe's “The Final Countdown”](https://www.youtube.com/watch?v=9jK-NcRmVcw).

### Architecture snapshot

![MRML Gigakernel architecture: owner-selected boot, a small privileged core, separate microVM service roles, and evidence grouped by test environment](docs/images/gigakernel-2026-12-03.svg)

**2026-12-03 UTC. Source commit: [`f01a41eba4847076bec958715390a074a26b1414`](https://github.com/mitchellmachine/mrml/commit/f01a41eba4847076bec958715390a074a26b1414).**
The diagram shows the placement rule and each service's role. Evidence is scoped to the environment in which it was collected:

- **Display and input:** [QEMU verified signed desktop echo and emulated keyboard input](docs/platform/UEFI_BOOT_MANAGEMENT.md#dragonair-desktop-scanout-check). The Dragonair displayed both unscaled and scaled diagnostic previews using synthetic input. Physical keyboard and mouse routes remain unverified. QEMU produced two separate xHCI admission routes without starting those driver guests.
- **Accessibility and storage:** [Windows UI Automation and Arch BRLTTY via AT-SPI](docs/accessibility/DEVELOPMENT_DESKTOP.md) were tested with private displays, not physical Braille. [USB write/readback and supervised FAT32 mount registration](docs/storage/STORAGE_AND_OPTICAL.md#native-usb-mass-storage-bring-up) have separate emulated and component evidence, not a physical USB write.
- **Graphics and IPC:** [CPU rendering](docs/gpu/graphics-api/CPU_REFERENCE.md) has focused tests. The [authenticated live service handoff](docs/gpu/graphics-api/GUEST_HANDOFF.md) and matched two-microVM IPC measurement remain open. Hosted results do not establish live guest performance.

[Previous architecture snapshot (2026-11-28 UTC)](docs/images/gigakernel-2026-11-28-desktop.svg).

### Security snapshot

![Gigakernel security layers: owner-controlled boot, signed microVM admission, memory protections, control-flow hardening, affected-CPU mitigations, and the remaining DMA ownership gate](docs/images/gigakernel-security-2026-11-29.svg)

**2026-11-29 UTC · GitHub baseline [fe55ba651ad6a1f92191e47956ebd861595b2442](https://github.com/mitchellmachine/mrml/commit/fe55ba651ad6a1f92191e47956ebd861595b2442).** This separate security snapshot keeps its original baseline and includes development fixture results. Those results do not establish features shipped by that baseline:

- **Memory and isolation:** Cold QEMU boots placed the same signed kernel at different virtual bases. The same signed service ran at two selected bases on Windows WHP and Linux KVM, with write/execute separation, an unmapped stack guard, and clean retirement. Service relocation is not production ASLR; trusted seed transfer and normal supervisor admission are still pending.
- **Control flow and CPU mitigations:** IBT landing-target checks and an experimental PE32+ KCFI fixture are not production kernel CET or KCFI enforcement. Hosted Intel and AMD checks cover selected affected CPU cases. Live eIBRS and IBPB enforcement across trust domains is still pending.
- **Device and boot boundary:** Strict boot fails closed when it cannot establish DMA coverage and exclusive ownership. The full authenticated service startup has not been verified, and hosted tests are not proof of isolation from the host.

See the [security model](docs/SECURITY.md) for trust assumptions and the [Gigakernel guide](docs/gigakernel.md) for evidence and limits.

## Software for Windows and Linux

You can run parts of MRML directly on x86-64 Windows and Linux without
booting the MRML operating system. These are host programs and libraries.
The no-native-fallback rule applies to workloads inside MRML OS, not to
software built for Windows or Linux.

| Category | Examples |
| --- | --- |
| Build and compiler tools | The `mrml` build, test, and audit frontend; the experimental Rust compiler driver |
| Local machine learning | The `mrml-cli` inference CLI, `mrml-trainer`, and model, tokenizer, and tensor libraries |
| Media and compression | Experimental AV1 and Opus codecs and a bounded Zstandard implementation |
| Source control | The native MRML Git client; Gitd and its authority services are tracked separately as Linux components |
| Virtualization tools | The WHP backend and runner on Windows; the KVM backend and runner on Linux |

Support varies by component, feature, and host. See
[Getting started](docs/human/GETTING_STARTED.md) for build commands and
[platform test results](docs/PLATFORM_TESTS.md) for what has been verified.
A hosted library or tool does not establish native MRML OS support.

[MRML Doors](packages/doors/README.md) is MRML's first-party Rust project
for running Windows applications in isolated guests on native Gigakernel,
Linux KVM, and Windows WHPX. The sandbox will be shared by separate Windows
and Linux ABI layers. The Windows layer targets
[Proton-level](https://github.com/ValveSoftware/Proton) compatibility for
Windows games on Steam. JIT compilation will be optional and controlled by
the guest's policy. The console fixture has passed hosted tests; guest
execution and Steam compatibility remain unverified.

**Platform roadmap:** x86-64 remains the primary target for MRML OS and
hardware bring-up. macOS host support and ARM64 (AArch64) support are planned;
neither is currently a supported target.

### GPT-OSS 20B benchmarks

GPT-OSS 20B MXFP4, Windows, one NVIDIA GeForce RTX 5070 Ti (16 GB),
December 10, 2026. Decode rates are medians across six matched rounds on
two prompts and exclude model loading, prompt evaluation, and the first token.

| Backend | Decode (tokens/s) |
| --- | ---: |
| MRML regular CUDA | 175.4 |
| MRML opt-in paired CUDA | 175.2 |
| llama.cpp CUDA (build 13098) | 234.5 |

MRML's published CUDA paths were about 25% lower in decode throughput than
llama.cpp CUDA in this test. Paired CUDA targets prompt processing: the
latest attention change cut the median full-reply wait after a chat history
rebuild from 2.93 s to 2.79 s versus the previous paired build (4.9% less time
within matched pairs; all 60 replies were byte-identical).

In a separate earlier run, an unpublished INT8 expert prototype reached
246.6 tokens/s versus 234.0 for llama.cpp CUDA. The prototype changed the
generated text and is not the published CUDA path.

[Run GPT-OSS locally](docs/gpu/GPT_OSS_CPU.md) ·
[Reproduce the decode and chat replay benchmarks](docs/gpu/GPT_OSS_REPLAY_BENCH.md)

## Toolchain and test-platform forks

MRML develops and tests a [rustc fork](https://github.com/mitchellmachine/rustc-cet)
alongside its own experimental compiler. The fork adds x86-64 CET code
generation and Windows shadow-stack defaults, an opt-in application profile
with a linked-binary verifier, and follow-up fixes for AMD64 UEFI packaging.
Windows shadow-stack activation was tested. On Linux, linked CET markers are
not proof of enforcement; activation depends on the loader and hardware.
[Standalone Oracle 6](docs/compiler/oracles/ORACLE-0006.md) is the Windows
and Linux development oracle. Use the r2 Linux archive or the original Windows
archive and verify either with the signed r2 manifest. The upstream pin in
[rust-toolchain.toml](rust-toolchain.toml) remains available for local comparisons.

For disposable Q35 firmware testing, the
[archived OVMF fork](https://github.com/mitchellmachine/ovmf-secure)
([development prerelease](https://github.com/mitchellmachine/ovmf-secure/releases/tag/edk2-stable202608-q35-ecam-dev.1)) describes the
Q35 PCIe configuration window as uncached device memory so MRML can validate
it. The fixture does not bypass Secure Boot or grant DMA access. The stock
firmware refusal remains a test control, and normal MRML boot still rejects
the scoped VT-d topology when it cannot prove segment-wide DMA coverage.

See the [test toolchain guide](docs/human/GETTING_STARTED.md#toolchain-and-test-platform-forks)
and the [Gigakernel notes](docs/gigakernel.md#ovmf-for-secure-boot-testing)
for exact test results.

## Security review

Code contributions are closed for security and project ownership reasons.

See the [security model](docs/SECURITY.md) for trust boundaries and claim limits.
Security-sensitive changes require review and test evidence. Use specialized
defensive tooling only within its authorized scope, and independently verify
automated findings.

Treat any coding model as a software supply-chain dependency. A model from an
unverified source can introduce security flaws through unsafe suggestions or
tampered components. Consider who controls the provider and its updates, where
a hosted service sends and stores data, and whether its jurisdiction allows
state-directed access or interference. That includes providers subject to the
PRC government, but country of origin alone is not evidence of a backdoor.
Verify provenance, isolate unfamiliar models from credentials and signing keys,
and review and test generated changes before merging.
See [ASD’s guidance on open-weight model risks](https://www.cyber.gov.au/sites/default/files/2026-11/Open-weight%20AI%20models%20Opportunities%20and%20cyber%20security%20risks.pdf).

## Status and evidence

Full-system Total MicroVM operation is **partially implemented**. Focused
hosted and emulated tests exercise specific parts of the design, but do not
establish production readiness, broad physical-hardware support, or
confidential computing. The compiler, codecs, and inference libraries are
also experimental; they are not complete replacements for established tools.

See [Project status](docs/PROJECT_STATUS.md) for what is implemented, what
was tested, and what remains open. Support claims should name the platform,
test, and exact scope of the result.

## Start here

| Document | Purpose |
| --- | --- |
| [Project overview](docs/human/OVERVIEW.md) | Goals, maturity, and current platform limits |
| [Getting started](docs/human/GETTING_STARTED.md) | Source and supported local toolchain |
| [UEFI USB bring-up](docs/platform/UEFI_BOOT_MANAGEMENT.md#bare-metal-usb-bring-up) | Firmware handoff and embedded FAT32 diagnostic on a spare USB stick |
| [Verify every commit](docs/human/VERIFY_COMMITS.md) | Verify published GitHub main and the commit-signing key transition |
| [Documentation map](docs/human/DOCUMENTATION.md) | Architecture, security, compiler, platform, and evidence records |
| [Machine documentation](docs/machine/README.md) | Detailed technical records for maintainers, tools, and auditors |
| [Embed the portable Tor library](docs/network/NETWORK_ADMINISTRATION.md#embedding-the-portable-tor-library) | Caller clocks, owned buffers, and offline stream retirement |

## Homepage, source, and contact

- Homepage: [mrml.ca](https://mrml.ca)
- Source: [github.com/mitchellmachine/mrml](https://github.com/mitchellmachine/mrml)
- Backup source mirror: [git.mrml.ca/mrml/mrml](https://git.mrml.ca/mrml/mrml) if GitHub is unavailable.
- Releases: [MRML releases](https://github.com/mitchellmachine/mrml/releases)
- Contact: [mitchellrenouf@mrml.ca](mailto:mitchellrenouf@mrml.ca)
