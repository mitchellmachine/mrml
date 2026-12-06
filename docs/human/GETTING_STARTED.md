# Getting started with MRML

MRML is an experimental research repository. You can inspect and build it
without installing or booting an operating system image. These are native
Windows and Linux host tools. They do not provide a native execution mode
inside MRML OS. x86-64 is the primary OS bring-up target; macOS host support
and ARM64 support are planned.

## 1. Get the source

Clone the canonical repository and enter it:

```sh
git clone https://github.com/mitchellmachine/mrml.git
cd mrml
```

Before trusting a checkout, follow [Verify commits](VERIFY_COMMITS.md).

## 2. Read the project boundaries

Start with the [Overview](OVERVIEW.md). Before making changes, read the root
`AGENTS.md`, [MRML values](../../VALUES.md), and the documents required there
for the subsystem you plan to change. The
[Documentation guide](DOCUMENTATION.md) helps locate them.

Do not interpret a design document as proof of implementation. Use source,
tests, and dated evidence to determine what works.

## 3. Select the pinned Rust toolchain

For x86-64 Linux and Windows development, install the signed standalone
[Oracle 5 bundle](../compiler/oracles/ORACLE-0005.md) and verify its checksums
before unpacking. Point `MRML_ORACLE5_ROOT` at the absolute installation
directory containing `bin` before sourcing the setup helper. For example,
on Linux:

```sh
export MRML_ORACLE5_ROOT=/absolute/path/to/oracle-5
source tools/toolchain/setup-oracle.sh
```

In Windows PowerShell:

```powershell
$env:MRML_ORACLE5_ROOT = 'C:\path\to\oracle-5'
. .\tools\toolchain\setup-oracle.ps1
```

The helpers verify the exact compiler commit and host and put the bundle on
PATH. The Windows bundle includes LLVM-MinGW; no MSVC or Windows SDK is
required. Do not leave `MRML_ORACLE5_ROOT` unset for standalone setup: that
selects the separate Oracle 4 rustup fallback retained for hosted CI. Do
not substitute an arbitrary installed nightly for either pin.

## 4. Bootstrap the build tool

Cargo is used only to bootstrap the repository-owned `mrml` frontend:

```sh
cargo build --locked
```

The executable is `target/debug/mrml` on Unix-like hosts and
`target\debug\mrml.exe` on Windows. Normal repository operations should use
this frontend rather than treating Cargo as a second public build system.

To inspect the configured workspace, run:

```sh
./target/debug/mrml doctor
```

## 5. Run checks appropriate to your change

Begin with the repository assurance check:

```sh
./target/debug/mrml assurance check
```

A repository-wide assurance failure is separate from a focused test result.
See the [compiler checkpoint](../compiler/CHECKPOINT.md#hosted-windows-file-operations)
for the known unsafe-policy blocker. Use [Project status](../PROJECT_STATUS.md)
for checks and evidence across the rest of the workspace.

Then run the focused tests for the files you changed. Broader Linux validation
can be requested through the frontend:

```sh
./target/debug/mrml test --all --target linux --release
```

For the focused native Windows runtime and compiler checks, use PowerShell:

```powershell
.\target\debug\mrml.exe test org.mrml.library.runtime --target windows --release
.\target\debug\mrml.exe test org.mrml.compiler.driver --target windows --release
.\target\debug\mrml.exe test org.mrml.compiler.core --target windows --release
```

See the [compiler checkpoint](../compiler/CHECKPOINT.md) for the exact test
results and their limits.

Some checks require particular hardware, firmware, virtualization support, or
credentials. A skipped or unavailable environment is not a passing result.
Record the exact command and outcome, and claim only what was exercised.

For the full host-compatible Windows suite, run
`target\debug\mrml.exe test --all --target windows --release` in PowerShell
(use `./target/debug/mrml test --all --target linux --release` on Linux).
WHP, Hyper-V, and VBS probes require native Windows and their own host
prerequisites. Wine does not provide Windows VMM coverage. See the
[full platform test record](../PLATFORM_TESTS.md) for the latest package results
and how the fail-fast runs were continued.

## 6. Understand build outputs

Native MRML artifacts are placed under `target/mrml-native/`. Build, package,
sign, release, and image creation are distinct stages. An artifact filename or
extension does not establish its identity or trust.

For the complete build model, read
[Build system](../build/BUILD_SYSTEM.md). For package extensions, read
[Artifact extensions](../packages/ARTIFACT_EXTENSIONS.md).

## Toolchain and test-platform forks

- **Rust:** Use [standalone Oracle 5](../compiler/oracles/ORACLE-0005.md)
  for MRML development on Windows and Linux. It comes from the
  [rustc fork](https://github.com/mitchellmachine/rustc-cet), not MRML's own
  experimental compiler. Set `MRML_ORACLE5_ROOT` to the verified installation;
  the build tool and differential tests reject any other compiler identity.
  Hosted CI retains the upstream Oracle 4 fallback in
  [rust-toolchain.toml](../../rust-toolchain.toml). Record linked CET metadata,
  process activation, and guest boot as separate observations.
- **Windows QEMU (WHPX):** Use the [patched fork](https://github.com/mitchellmachine/qemu-cet)
  ([development prerelease](https://github.com/mitchellmachine/qemu-cet/releases/tag/v11.1.0-cet-dev.1)) when reproducing
  the affected stock OVMF boot on Windows. It avoids a redundant write
  request only when every vCPU already reports the exact locked
  IA32_FEATURE_CONTROL value. It does not ignore faults or turn off CET.
  Separate WHP probes tested IBT and shadow stacks; those are not tests of
  the Gigakernel's own CET enforcement.
- **Dasharo:** Use the [pinned Q35 smoke lane](../platform/DASHARO_Q35.md) for
  day-to-day firmware compatibility. It checks the loader policy refusal.
- **OVMF security controls:** Use the [archived patched firmware fork](https://github.com/mitchellmachine/ovmf-secure)
  ([development prerelease](https://github.com/mitchellmachine/ovmf-secure/releases/tag/edk2-stable202608-q35-ecam-dev.1)) only as an opt-in,
  disposable Q35 fixture for the PCIe configuration-space (ECAM) check.
  Preserve stock OVMF as the negative control. Neither fork supplies
  DMA authorization or replaces MRML's normal Secure Boot, release, and
  IOMMU checks.

For test reports, record the accelerator, firmware build and opt-in setting,
CPU flags, and terminal boot stage. See the [Gigakernel fork evidence](../gigakernel.md#qemu-and-ovmf-for-secure-boot-testing)
for upstream and local commit IDs. These are separate upstream-derived
toolchain and test projects under their own licenses, not dependencies to
copy into the CC0 MRML source tree.

## Next steps

- Follow [Roadmap](../ROADMAP.md) for dependency-ordered OS work.
- Use [Recovery](../RECOVERY.md) when resuming work without reliable context.
