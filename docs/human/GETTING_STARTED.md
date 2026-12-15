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
[Oracle 6 bundle](../compiler/oracles/ORACLE-0006.md). Download Linux from
`oracle-6-r2` or Windows from `oracle-6`, then verify either archive against
the signed r2 manifest before unpacking. Before sourcing the setup helper,
point `MRML_ORACLE6_ROOT` at the absolute installation directory
containing `bin`. On Linux:

```sh
export MRML_ORACLE6_ROOT=/absolute/path/to/oracle-6
source tools/toolchain/setup-oracle.sh
```

In Windows PowerShell:

```powershell
$env:MRML_ORACLE6_ROOT = 'C:\path\to\oracle-6'
. .\tools\toolchain\setup-oracle.ps1
```

The helpers verify the exact compiler commit and host and put the bundle on
PATH. The Windows bundle includes LLVM-MinGW; no MSVC or Windows SDK is
required. Do not leave `MRML_ORACLE6_ROOT` unset for standalone setup: that
selects the separate Oracle 4 rustup fallback for local comparisons. Hosted
CI requires a verified Oracle 6 prefix.

## 4. Bootstrap the build tool

Cargo is used only to bootstrap the repository-owned `mrml` frontend:

```sh
cargo build --locked
```

The executable is `target/debug/mrml` on Unix-like hosts and
`target\debug\mrml.exe` on Windows. Normal repository operations should use
this frontend rather than treating Cargo as a second public build system.

Use top-level `--help` to see the frontend's usage without loading the workspace.
On Linux:

```sh
./target/debug/mrml --help
```

On Windows, use PowerShell:

```powershell
.\target\debug\mrml.exe --help
```

For hosted `build` and `test` commands, place the component ID immediately
after the command to select one component. Without a component selector,
`--all` selects all target-compatible components. Omit both to use the
target's default selection. If you omit `--target`, the frontend uses the current host family,
as it does with `--target host`.

If the frontend reports `NoMatchingComponents`, run
`./target/debug/mrml list --output structured` on Linux or
`.\target\debug\mrml.exe list --output structured` in PowerShell. Find the
component ID or path and check its
[target declarations](../build/BUILD_SYSTEM.md#manifest-lockfile-profiles-and-isolation).

To inspect the configured workspace, run:

```sh
./target/debug/mrml doctor
```

For a parser-only item count, save the example from
[Inspect one Rust source file](../COMPILER.md#inspect-one-rust-source-file)
as `example.rs`. With the `mrml-rustc` driver on `PATH`, select the target OS
and supply `--features`, even when the feature set is empty.

```text
mrml-rustc --inspect-source example.rs --target-os linux --features
```

The driver reports the active item count for the named file without
following child modules.

## 5. Run checks appropriate to your change

Begin with the repository assurance check:

```sh
./target/debug/mrml assurance check
```

A repository-wide assurance failure is separate from a focused test result.
Record the exact failed check. See
[Workspace checks and generated inventories](../PROJECT_STATUS.md#workspace-checks-and-generated-inventories)
for the scope of assurance and where to find current evidence.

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

- **Rust:** Use [standalone Oracle 6](../compiler/oracles/ORACLE-0006.md)
  for MRML development on Windows and Linux. It comes from the
  [rustc fork](https://github.com/mitchellmachine/rustc-cet), not MRML's own
  experimental compiler. Set `MRML_ORACLE6_ROOT` to the verified installation;
  the build tool and differential tests reject any other compiler identity.
  Hosted CI requires the signed Oracle 6 r2 manifest. For local Oracle 4
  comparison, use [rust-toolchain.toml](../../rust-toolchain.toml). Record linked
  CET metadata, process activation, and guest boot as separate observations.
- **OVMF security controls:** Use the [archived patched firmware fork](https://github.com/mitchellmachine/ovmf-secure)
  ([development prerelease](https://github.com/mitchellmachine/ovmf-secure/releases/tag/edk2-stable202608-q35-ecam-dev.1)) only as an opt-in,
  disposable Q35 fixture for the PCIe configuration-space (ECAM) check.
  Preserve stock OVMF as the negative control. The fixture does not supply
  DMA authorization or replace MRML's normal Secure Boot, release, and
  IOMMU checks.

For test reports, record the accelerator, firmware build and opt-in setting,
CPU flags, and terminal boot stage. See the [Gigakernel OVMF evidence](../gigakernel.md#ovmf-for-secure-boot-testing)
for upstream and local commit IDs. These are separate upstream-derived
toolchain and test projects under their own licenses, not dependencies to
copy into the CC0 MRML source tree.

## Next steps

- Follow [Roadmap](../ROADMAP.md) for dependency-ordered OS work.
- Use [Recovery](../RECOVERY.md) when resuming work without reliable context.
