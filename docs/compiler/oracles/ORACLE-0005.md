# MRML Rust oracle generation 0005

Oracle 5 is the standalone MRML development oracle on x86-64 Windows and Linux.
Hosted CI can still use the historical Oracle 4 upstream fallback until its
standalone images are provisioned.

- full commit: `df75c16c97e310baa8accd9e056daa44cc2450c2`
- compiler: `rustc 1.102.0-nightly`, LLVM 23.1.6
- [Standalone release](https://github.com/mitchellmachine/rustc-cet/releases/tag/oracle-5)
- [Release validation](https://github.com/mitchellmachine/rustc-cet/releases/download/oracle-5/ORACLE-5-VALIDATION.md)

Verify the signed checksums against the maintainer's authorized signing key
before extracting. Set `MRML_ORACLE5_ROOT` to the absolute installed prefix and
put its `bin` first on PATH. Windows also needs the archive's
`llvm-mingw/bin`; Linux uses the host's C toolchain for native linking. For
UEFI builds on Linux, install the separately signed UEFI target package into
the same prefix. Both host bundles emit NVIDIA PTX; this is not a GPU runtime
or firmware boot claim.

The Windows overflow and nested-slice probes require a real illegal-instruction
exception at a `UD2` in the generated fixture. The isolated child observes the
exception before Windows unwinds through generated code. It does not accept a
generic fast-fail exit or disable shadow stacks. The same eleven inputs passed
with per-process shadow stacks on and off on the Windows development host.


## Adoption checks

On the migration based on MRML main `82ac06ded0212075590911834159babf11d31346`,
native Windows GNU LLVM and Arch WSL2 each passed 1,498 compiler core tests
and 20 compiler driver tests with rustup absent from PATH. Each built the
locked MRML CLI offline and linked the AMD64 UEFI bootloader. Native input
audit and repository assurance passed on Windows. After removal of the old
host toolchains, both default Rust and Cargo resolved to the standalone
Oracle 5 installation and no rustup command resolved. These checks do not
claim full hosted CI equivalence, physical firmware boot, or GPU execution.
