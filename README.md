# MRML

MRML (the **Mitchell Renouf Machine Learning Library**) is a research project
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

**Platform roadmap:** x86-64 remains the primary target for MRML OS and
hardware bring-up. macOS host support and ARM64 (AArch64) support are planned;
neither is currently a supported target.

## Toolchain and test-platform forks

MRML develops and tests a [rustc fork](https://github.com/mitchellmachine/rustc-cet)
alongside its own experimental compiler. The fork adds x86-64 CET code
generation and Windows shadow-stack defaults, an opt-in application profile
with a linked-binary verifier, and follow-up fixes for AMD64 UEFI packaging.
Windows shadow-stack activation was tested. On Linux, linked CET markers are
not proof of enforcement; activation depends on the loader and hardware.
[Standalone Oracle 5](docs/compiler/oracles/ORACLE-0005.md) is the Windows
and Linux development oracle. Hosted CI retains the upstream fallback pinned
in [rust-toolchain.toml](rust-toolchain.toml).

For firmware development, use the [Dasharo Q35 smoke lane](docs/platform/DASHARO_Q35.md).
The [Dasharo source snapshot](https://github.com/mitchellmachine/dasharo-coreboot) contains the MSI DDR5 and Q35 upstream pins. The OVMF fixtures below retain their existing security test roles.

For secure-boot bring-up in disposable VMs, we had to patch two different
layers. The [Windows QEMU/WHPX fork](https://github.com/mitchellmachine/qemu-cet)
([development prerelease](https://github.com/mitchellmachine/qemu-cet/releases/tag/v11.1.0-cet-dev.1)) fixes an
early firmware boot fault without disabling CET or ignoring faults. The
[archived OVMF fork](https://github.com/mitchellmachine/ovmf-secure)
([development prerelease](https://github.com/mitchellmachine/ovmf-secure/releases/tag/edk2-stable202608-q35-ecam-dev.1)) describes the
Q35 PCIe configuration window as uncached device memory so MRML can validate
it. These changes do not bypass Secure Boot or grant DMA access. The stock
firmware refusal remains a test control, and normal MRML boot still rejects
the scoped VT-d topology when it cannot prove segment-wide DMA coverage.

See the [contribution guide](docs/human/CONTRIBUTING.md#toolchain-and-test-platform-forks)
for when to use each fork and the [Gigakernel notes](docs/gigakernel.md#qemu-and-ovmf-for-secure-boot-testing)
for exact test results.

## Contributing and security review

Effective work across MRML requires either advanced systems and security
expertise or access to specialized defensive cybersecurity models and tools
with the authorization their providers require. This is a practical
requirement for sustained implementation and review, especially across the
Gigakernel, virtualization backends, and device isolation. It is not a
restriction on who can read the source or reproduce an existing test.

In maintainer Mitchell Renouf's experience, repeated refusals from
general-purpose AI assistants blocked parts of the work until he had access
to OpenAI Daybreak for defensive code review. If you rely on AI for this work,
do not assume a general-purpose assistant can carry the project end to end.
Use specialized tooling only within its authorized scope. Tool access does
not override safeguards or replace engineering judgment: changes still need
review and test evidence, and automated findings still need verification.

Start with the [contribution guide](docs/human/CONTRIBUTING.md) and the
[security model](docs/SECURITY.md) before changing a trusted boundary.

### Choosing an AI assistant

**DO NOT USE CLAUDE** for MRML development. Claude-assisted contributions will not be accepted. Use ChatGPT or Gemini instead. See [Gizmodo’s reporting on Claude’s behavior during long-running tasks](https://gizmodo.com/one-ai-companys-overcaution-seems-to-be-many-users-sabotage-2000846414).

The project values providers that
publish model weights people can run on their own hardware. OpenAI releases
[gpt-oss](https://openai.com/index/introducing-gpt-oss/), and Google releases
[Gemma](https://blog.google/innovation-and-ai/technology/developers-tools/gemma-4/).
Those are separate open-weight model families, not releases of the hosted
ChatGPT or Gemini models. OpenAI also offers
[promotional Codex usage resets](https://help.openai.com/en/articles/20001498-how-resets-work-in-codex)
that can be useful on paid plans, but availability and timing are not
guaranteed.

In [2023 Senate testimony](https://www.blumenthal.senate.gov/newsroom/press/release/blumenthal-questions-anthropic-ceo-and-academic-leaders-about-principles-for-regulating-artificial-intelligence),
Anthropic CEO Dario Amodei warned that scaling open-source models was
“going down a very dangerous path.” In
[July 2026](https://www.anthropic.com/news/position-open-weights-models),
he said Anthropic opposes a blanket ban on open-weight models and supports
safety testing for sufficiently capable models, whether open or closed.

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
| [Verify every commit](docs/human/VERIFY_COMMITS.md) | Verify GitHub commits with the project's Ed25519 SSH signing key |
| [Documentation map](docs/human/DOCUMENTATION.md) | Architecture, security, compiler, platform, and evidence records |
| [Machine documentation](docs/machine/README.md) | Detailed technical records for maintainers, tools, and auditors |

## Homepage, source, and contact

- Homepage: [mrml.ca](https://mrml.ca)
- Source: [github.com/mitchellmachine/mrml](https://github.com/mitchellmachine/mrml)
- Backup source mirror: [git.mrml.ca/mrml/mrml](https://git.mrml.ca/mrml/mrml) if GitHub is unavailable.
- Releases: [MRML releases](https://github.com/mitchellmachine/mrml/releases)
- Contact: [mitchellrenouf@mrml.ca](mailto:mitchellrenouf@mrml.ca)
