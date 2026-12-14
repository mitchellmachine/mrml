# MRML Rust oracle generation 0006

Oracle 6 is the standalone MRML development oracle for x86-64 Windows
GNU LLVM and x86-64 Linux GNU. The bootstrap and differential tests
select it with `MRML_ORACLE6_ROOT`. Oracle 4 remains a local comparison
pinned by `rust-toolchain.toml`.

- Compiler build commit `725c06fe9f32c87125361fadd06faa19be82ee0a`
- Compiler `rustc 1.102.0-nightly`, LLVM 23.1.7
- Signed source commit `e28ea1c8b6a9ea6620019e597a2b1b5babc1339e`
- Shared source tree `b3dcd71d8b3333099fd0fee19add0d5c211436e5`
- SSH-signed `oracle-6-r2` tag object `d0cf754009641d4ffeb8d53a911fb491f087d7e6`
- r2 `SHA256SUMS` SHA-256 `81fffa86a0a1cb59900138d561aed2909ba69e37af400e9b2d31cde9fb580823`

The r2 tag binds the checksum manifest to the signed source commit.
The shipped compiler reports the original binary build commit. Both commits
have the same Git source tree.

## Install and verify

Download the archive for your host. The [Oracle 6 r2 release](https://github.com/mitchellmachine/rustc-cet/releases/tag/oracle-6-r2)
supplies the combined Linux archive. The [original Oracle 6 release](https://github.com/mitchellmachine/rustc-cet/releases/tag/oracle-6)
still supplies the same Windows archive.

| Host archive | SHA-256 |
| --- | --- |
| [Linux GNU x86-64](https://github.com/mitchellmachine/rustc-cet/releases/download/oracle-6-r2/rust-oracle-6-x86_64-unknown-linux-gnu.tar.xz) | `3eb800fcd34a0205bf09082e5a99a5b210d261065a9ba2d73b59216589322d7d` |
| [Windows GNU LLVM x86-64](https://github.com/mitchellmachine/rustc-cet/releases/download/oracle-6/rust-oracle-6-x86_64-pc-windows-gnullvm.tar.xz) | `63ae2830ba9f0e1f54178f9ab6c9e536a6cb4a8a9864d5cd8a8c112e14787744` |

For **either host**, download the r2 [SHA256SUMS](https://github.com/mitchellmachine/rustc-cet/releases/download/oracle-6-r2/SHA256SUMS)
and [SHA256SUMS.sig](https://github.com/mitchellmachine/rustc-cet/releases/download/oracle-6-r2/SHA256SUMS.sig).
Use the allowed-signers file from a trusted, [verified MRML checkout](../../human/VERIFY_COMMITS.md),
or the original release's [oracle-6-signers](https://github.com/mitchellmachine/rustc-cet/releases/download/oracle-6/oracle-6-signers)
after independently confirming the maintainer's fingerprint
`SHA256:mFsQ01MZkR4L6R7ptdY6g+GL688TqAzcfHCXQxRCkyc`.

From the download directory in Bash (Git Bash also works on Windows), set
`signers` to the trusted file and `archive` to the downloaded host filename.
Check that the first command prints the fingerprint above. Compare the final
digest with the matching line in the verified manifest before extracting.
Stop if a verification step fails.

```bash
ssh-keygen -E sha256 -lf "$signers"
printf '%s  SHA256SUMS\n' '81fffa86a0a1cb59900138d561aed2909ba69e37af400e9b2d31cde9fb580823' |
  sha256sum --check &&
  ssh-keygen -Y verify -f "$signers" \
    -I 361605294+mitchellmachine@users.noreply.github.com \
    -n rustc-cet-oracle-6 -s SHA256SUMS.sig < SHA256SUMS &&
  sha256sum "$archive"
```

Extract beside the existing installation. Follow [Getting started](../../human/GETTING_STARTED.md#3-select-the-pinned-rust-toolchain)
to set the absolute prefix, load the host-specific setup helper, and bootstrap
the frontend. Check `rustc -Vv` and run `mrml doctor --output structured`
from the checkout using that frontend.

Both archives include the AMD64 UEFI, freestanding x86-64, and NVPTX
sysroots. Windows uses the bundled LLVM-MinGW. Linux uses the host's native
linking tools. Building the EFI image exercises code generation and linking for
UEFI. The SM100 and SM120 checks emit PTX assembly and exercise NVPTX code
generation. Firmware boot, runtime CET enforcement, UEFI KCFI, and GPU
execution require separate validation.

## Hosted CI qualification

The workflows use the same r2 manifest and per-host archives. The installer
checks the pinned owner fingerprint and manifest digest, verifies the signature
and archive, then selects the verified prefix. The r2 Linux archive includes
the matching `librustc-nightly_rt.asan.a` in its host sysroot and a relocatable
launcher that supplies Cargo and its subprocesses with the verified OpenSSL
ABI 4 libraries. The original rustc and Cargo binaries keep their build identity.

The [build and test run](https://github.com/mitchellmachine/mrml/actions/runs/47703519800)
and [AddressSanitizer run](https://github.com/mitchellmachine/mrml/actions/runs/47703519899)
track hosted qualification of checkpoint `5075268c80e6f25afdc9b37a998a32275dee24ed`.

Use the `linux` or `windows` job for the exact MRML source commit as the host
test receipt. The signed r2 manifest's host archive digest identifies the
toolchain input. The regular workflow has no artifact upload step. The Security
Map workflow uploads its report and usage notes. Use the
[release evidence checklist](../../build/CI.md#match-ci-evidence-to-a-release-artifact)
to match distributed bytes to a build receipt or record artifact provenance as
unverified when the digest binding is missing.

The shipped Windows compiler supplies the normal GNU LLVM startup inputs
through its bundled Clang driver. MRML's native Windows builder uses the
absolute bundled LLD with explicit self-contained CRT inputs. This keeps
native builds independent of any other LLD on the shell's PATH.

The experimental application profile covers standalone host Rust crates.
Its artifact checks and compiler lint are useful for controlled fixtures.
They grant no admission or capabilities and require separate evidence for
production use, runtime CET, service imports, and UEFI KCFI.

## Original Oracle 6 packaging evidence

The original tag object `0a5e6c1578ade974541ff1bc60388f259cfc888e` binds
the original manifest, SHA-256
`e6125b2432151bbb9ed23558aecb52e3f24e4f3f1adf8d27f8d2dcf9131159ab`.

The original Linux archive had SHA-256
`2f9282ad478f507cbffb26188fb57f1e113baa89a61d1bea71135625bd42069c`.
A benign AddressSanitizer link on Arch failed with that archive because
its sysroot lacked `librustc-nightly_rt.asan.a`.

## Roll back

Keep the [Oracle 5 prefix](ORACLE-0005.md). Open a new shell from the prior
MRML revision, set `MRML_ORACLE5_ROOT` to that verified prefix, and source
that revision's setup helper. With a fresh build directory, bootstrap and
run doctor again to confirm it reports `df75c16c97e310baa8accd9e056daa44cc2450c2`.
