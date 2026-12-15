# MRML Doors offline console PE inspection

The host-only [Doors PE library](../packages/doors/pe/mrml.toml) produces a
read-only import plan for the first-party console fixture. It reuses
Gigakernel's checked PE32+
layout, entry and relocation validation, and resolves names through the
existing compatibility library. The plan borrows the inspected bytes and
describes typed operations and image-relative IAT slots. It grants no
execution, mappings, or host resources.

The standard `PeImage` entry points used by trusted boot and ordinary
application loading still refuse imports. The separate
`PeFileInspection` view gives the offline inspector checked, file-backed
read-only data and cannot be converted into the type used for loading.
The Doors profile requires a console executable, one unbound descriptor for
`kernel32.dll`, an independent lookup table and IAT with equal initial
entries, and exactly one each of `GetStdHandle`, `WriteFile` and
`ExitProcess`. Metadata reads stay within logical, file-backed, read-only
section ranges. The inspector rejects overlap between the IAT and consumed
import metadata or other declared directory regions. Base relocations
targeting any part of the IAT are refused. Ordinals, alternate libraries or
symbols, duplicate operations, bound and delayed imports, TLS and CLR
activation are outside the profile. The reference image's debug, exception
and load-configuration directories are checked as file-backed metadata.
Their runtime behavior remains unsupported. [PE/COFF import and image
layout specifications](https://learn.microsoft.com/en-us/windows/win32/debug/pe-format)

The [headless readiness matrix](WINE_HEADLESS_READINESS.md) compares the
exact no-CRT image with a build-only standard-Rust sample and records the
current profile, ABI, and launch requirements.

## Inspect the accepted import profile

`ConsolePePlan::import_summary` reports the selected
`Kernel32NamedConsole` profile and its three admitted imports as values.
The caller does not need file bytes, IAT addresses, or startup state to read
the summary. `check_named_imports` compares local (module, function)
requirements to those bindings. The module name is ASCII case-insensitive
and the function name is exact, following the existing resolver. A refusal
reports the first unmet request index, starting at zero.

An empty requirements list succeeds without changing the summary. An image
with no declared imports remains outside the three-import console profile.
These hosted checks leave inspection, mapping, and execution policy unchanged.

## Test-only console-text import

A hosted PE unit test substitutes the named `kernel32.dll!WriteConsoleW`
entry for `WriteFile` in its in-memory fixture and checks that the default
inspector refuses that image. The test module reuses the private checked
import walk, classifies only the three names needed by the screen-buffer
fixture, and selects the synthetic call by the checked IAT slot in two
import orders. The UTF-16 input comes from the fixture's file-backed
read-only section. The entry page contains zero bytes and the test calls
the Rust fixture directly. The replay checks four code units written,
seven UTF-8 stdout bytes, and exit `0x01020325`.

## Checked page references

`ConsolePePlan::page_references` describes the page containing the checked
file-backed entry byte and the pages containing each exact eight-byte IAT
slot. Each slot retains its symbolic operation. The reference includes the
full file-backed IAT extent, including its terminator. It uses checked
4 KiB page boundaries within the bounded `SizeOfImage` and keeps RX and R
section intent explicit for the cited bytes. The table can span pages, so
slots are checked individually.

## Offline image layout

`PeFileInspection` reports the declared file-backed header coverage and the
checked section records. Each record retains the logical virtual size, raw
file extent and access flags. `ConsolePePlan::layout` uses those records to
describe image-relative logical ranges, file-backed prefixes and zero-fill
tails. Raw file padding beyond the logical range stays visible in the raw
file extent and contributes no logical coverage.

The page summary reports uniform intent only when the covered extents agree.
It reports conflicting intent when they differ and leaves a page unclassified
when no declared header or logical section touches it. Bytes between covered
extents remain unclassified even within a page with uniform intent. The
layout grants no mapping or execution authority and specifies no final page
permissions.

`ConsolePeLayout::page_coverage` partitions one aligned, image-relative
4 KiB page into ascending, half-open RVA spans. Each span describes
file-backed bytes, declared zero-fill or an unclassified hole. Raw padding
has no logical coverage. The query refuses an out-of-image or unaligned page
and refuses overlapping coverage before returning any spans. Access intent
is available separately through `page_intent`.

## Read-only hosted startup pairing

`ConsolePePlan::bind_hosted_startup` pairs an already inspected file plan
with one caller-selected `StartupSession`. The exact payload must match
the inspected bytes, including bytes outside the import tables. A mismatch
leaves the image and the startup session unchanged. The view exposes the
original entry RVA, image size and symbolic import bindings alongside
read-only startup state. It creates no installed identity. The immutable
image loan remains in the [application owner checklist](../packages/doors/LIFECYCLE.md#installed-application-byte-handoff).

The hosted composition test pairs one checked image with two separate
startup sessions. The ordinary caller writes and supplies a full-width exit
to one session, then checks that only that session reports the output and
exit. The peer stays pending with an untouched output buffer. Retirement
still uses the session's local capture operation. The image view performs
neither authenticated terminal ingress nor installed retirement.

The [external inspection caller](../packages/doors/pe/fixtures/hosted_inspection.rs)
uses `HostedConsolePlan::import_summary` on the paired view. Build the
first-party console image as described below, then run the hosted caller
from the repository root. It opens `target/doors/reference/console.exe`
as inert data and checks its exact 7,680-byte length and the SHA-256
listed below before PE inspection. The caller refuses mismatched bytes
and selects two independent local startup sessions in turn. Its only
output is the typed profile and count.

~~~text
Kernel32NamedConsole: 3 imports
~~~

Neither the pairing nor this report supplies the authenticated installed
image loan, same-launch terminal delivery, or retirement evidence.

## Hosted qualification

Use Oracle 6 at `725c06fe9f32c87125361fadd06faa19be82ee0a`. Run
`mrml test org.mrml.library.windows-compat-pe --target windows --release` on
Windows and the same command with `--target linux` on Debian 13 WSL ext4 as a
non-root user. The focused tests cover the three-slot plan, ordinary loader
refusal, alternate DLL and function names, the GUI subsystem, reads from
writable sections, and base relocation records that overlap the address table.
The page-reference cases cover split-page IAT slots and refusal of empty,
overflowing or out-of-image page spans. They use first-party synthetic
images for inspection only. The layout tests cover raw padding, virtual
zero-fill, a section with no file backing, a whole-page hole and the
conflicting-intent rule. Run the hosted
Gigakernel suite with `mrml test org.mrml.system.kernel --target PLATFORM --release`,
where `PLATFORM` is `windows` or `linux`.

Build the exact original executable as described in the
[console fixture replay](WINE_CONSOLE_CHECKPOINT.md#replay-and-evidence).
Confirm its SHA-256 is
`ae0d30da4fbcaea943bf4e10e0e52ff2a44ba97228f55ffe4458857f1b0a1856`.
The Rust replay helper reads the PE as data. After the package tests have
built the libraries, pass `target/mrml-native/windows/release` or
`target/mrml-native/linux/release` as `ARTIFACTS` below. Choose a fresh
output path in the workspace. Windows executable output should use `.exe`.

~~~text
rustc --edition 2024 -D warnings -C panic=abort -C opt-level=2 -L dependency=ARTIFACTS --extern mrml_kernel=ARTIFACTS/libmrml_kernel.rlib --extern mrml_windows_compat_pe=ARTIFACTS/libmrml_windows_compat_pe.rlib packages/doors/pe/fixtures/inspect_console.rs -o INSPECTOR
rustc --edition 2024 -D warnings -C panic=abort -C opt-level=2 -L dependency=ARTIFACTS --extern mrml_windows_compat=ARTIFACTS/libmrml_windows_compat.rlib --extern mrml_windows_compat_pe=ARTIFACTS/libmrml_windows_compat_pe.rlib --extern mrml_crypto=ARTIFACTS/libmrml_crypto__core.rlib packages/doors/pe/fixtures/hosted_inspection.rs -o HOSTED_INSPECTOR
HOSTED_INSPECTOR
INSPECTOR target/doors/reference/console.exe
INSPECTOR --page-references target/doors/reference/console.exe
INSPECTOR --layout target/doors/reference/console.exe
INSPECTOR --page-coverage 0x2000 target/doors/reference/console.exe
~~~

Both hosts reported an entry RVA of `0x1000`, an image size of `0xb000` and
these IAT slots for the exact fixture. The same replay also checks that
`PeImage::parse` and `PeImage::parse_with_limit` at both the kernel and
service limits return `UnsupportedImports`.

| Operation | IAT RVA |
| --- | ---: |
| GetStdHandle | `0x21d8` |
| WriteFile | `0x21e0` |
| ExitProcess | `0x21d0` |

The second replay also reports the RX entry page at `0x1000`, the complete
file-backed IAT span `[0x21d0, 0x21f0)`, and each slot on the R page at
`0x2000`. These references describe immutable fixture data and section
intent. Actual mapping and runtime evidence remain pending.

The layout replay reports checked header coverage, section extents and the
observed access intent of each image-relative page.

The public Wine and Microsoft references and the Windows execution receipt
remain in the [first-party console checkpoint](WINE_CONSOLE_CHECKPOINT.md).
The next mapping step needs application-only admission for the exact guest
and image generation, checked guest address translations, and final RX code
and R import-slot protections after staging. The plan carries image-relative
slots and typed operations. Trusted boot continues to use the normal parser.
Publication of an application result will require authenticated ingress
from the exact application instance, confirmed guest teardown, and matching
projection retirement. Native Gigakernel, KVM and WHPX still require the
same compatibility guest and separate runtime evidence.
