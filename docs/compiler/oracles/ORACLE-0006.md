# MRML Rust oracle generation 0006

Oracle 6 is the standalone MRML development oracle for x86-64 Windows
GNU LLVM and x86-64 Linux GNU. The bootstrap and differential tests
select it with `MRML_ORACLE6_ROOT`. The GitHub workflows verify the release
manifest against the pinned owner fingerprint and manifest digest, verify the
selected archive, and require the resulting prefix. Oracle 4 remains a local
comparison pinned by `rust-toolchain.toml`.

- full compiler commit: `725c06fe9f32c87125361fadd06faa19be82ee0a`
- compiler: `rustc 1.102.0-nightly`, LLVM 23.1.7
- signed tag object: `0a5e6c1578ade974541ff1bc60388f259cfc888e`
- signed source commit: `e28ea1c8b6a9ea6620019e597a2b1b5babc1339e`
- shared source tree: `b3dcd71d8b3333099fd0fee19add0d5c211436e5`
- signed checksum manifest SHA-256: `e6125b2432151bbb9ed23558aecb52e3f24e4f3f1adf8d27f8d2dcf9131159ab`

The release tag binds the checksum manifest to an SSH-signed source commit.
The shipped compiler reports the original binary build commit. Both commits
have the same Git source tree.

## Install and verify

Download the appropriate archive, `SHA256SUMS`, `SHA256SUMS.sig`, and
`oracle-6-signers` from the [Oracle 6 release](https://github.com/mitchellmachine/rustc-cet/releases/tag/oracle-6).
Confirm the release signing fingerprint
`SHA256:mFsQ01MZkR4L6R7ptdY6g+GL688TqAzcfHCXQxRCkyc` against a trusted
copy of the maintainer's public key. Follow the release instructions for
`ssh-keygen -Y verify` and compare the archive digest against the verified manifest.

| Archive | SHA-256 |
| --- | --- |
| `rust-oracle-6-x86_64-pc-windows-gnullvm.tar.xz` | `63ae2830ba9f0e1f54178f9ab6c9e536a6cb4a8a9864d5cd8a8c112e14787744` |
| `rust-oracle-6-x86_64-unknown-linux-gnu.tar.xz` | `2f9282ad478f507cbffb26188fb57f1e113baa89a61d1bea71135625bd42069c` |

Extract beside the existing installation. Follow [Getting started](../../human/GETTING_STARTED.md#3-select-the-pinned-rust-toolchain)
to set the absolute prefix, load the host-specific setup helper, and bootstrap
the frontend. Check `rustc -Vv` and run `mrml doctor --output structured`
from the checkout using that frontend.

Both archives include the AMD64 UEFI, freestanding x86-64, and NVPTX
sysroots. Windows uses the bundled LLVM-MinGW. Linux uses the host's native
linking tools. Compiling EFI and PTX fixtures establishes linker and code
generation coverage. Firmware boot, runtime CET enforcement, UEFI KCFI,
and GPU execution require separate validation.

## Hosted CI availability

The address-sanitizer job requires the matching
`librustc-nightly_rt.asan.a` in the Linux sysroot. The published Oracle 6
Linux archive does not contain that runtime. A benign AddressSanitizer link
failed on Arch for that exact missing file. The job fails explicitly until it
has a verified release input with the runtime.

The shipped Windows compiler supplies the normal GNU LLVM startup inputs
through its bundled Clang driver. MRML's native Windows builder uses the
absolute bundled LLD with explicit self-contained CRT inputs. This keeps
native builds independent of any other LLD on the shell's PATH.

The experimental application profile covers standalone host Rust crates.
Its artifact checks and compiler lint are useful for controlled fixtures.
They grant no admission or capabilities and require separate evidence for
production use, runtime CET, service imports, and UEFI KCFI.

## Oracle 6 r2 packaging revision

The combined Linux archive keeps the original rustc and Cargo payloads.
It includes the matched ASan runtime in the host sysroot and a relocatable
Cargo launcher that supplies the verified OpenSSL ABI 4 libraries to
Cargo and its subprocesses. Windows archive bytes are identical to
the original release.

- combined Linux archive SHA-256: `3eb800fcd34a0205bf09082e5a99a5b210d261065a9ba2d73b59216589322d7d`
- combined checksum manifest SHA-256: `81fffa86a0a1cb59900138d561aed2909ba69e37af400e9b2d31cde9fb580823`

The original Oracle 6 tag authenticates the original manifest above.
This candidate has a distinct manifest and needs separate signed
publication provenance before CI can accept it. CI retains the owner
signature check and the full address-sanitizer workflow.


## Roll back

Keep the [Oracle 5 prefix](ORACLE-0005.md). Open a new shell from the prior
MRML revision, set `MRML_ORACLE5_ROOT` to that verified prefix, and source
that revision's setup helper. With a fresh build directory, bootstrap and
run doctor again to confirm it reports `df75c16c97e310baa8accd9e056daa44cc2450c2`.
