# Storage invariants and recovery

[Design index](README.md) ┬╖ **PLANNED**. Extend the existing native
Storage service. Keep the [VFS and provider split](BOUNDARIES.md) even
in a single-writer prototype. This is a logical contract. Encoding and
profile admission remain open under [review](REVIEW.md).

## One object through many operations

- Reuse [VolumeId and StorageObjectId](../../packages/services/storage/src/identity.rs).
  The durable key combines a nonzero 16-byte volume ID and nonzero local
  number. Advance the [object ID allocator](../../packages/services/storage/src/object_id_allocator.rs)
  in the creation transaction. Never recycle a committed ID within the
  volume. Exhaustion stops creation. Never publish a provisional handle.
  A restored copy requires explicit admission as a distinct incarnation.
- Keep separate counters for committed root, object revision, security
  revision, handle slot, mount, policy, grant and device. Refuse wrap.
  Bind a directory entry to the exact child and expected revision. Rename
  changes the namespace while retaining object identity. Initially allow a
  single parent per object and forbid directory cycles.
- A committed object binds type, length, verified extents or directory
  entries, owner, complete [security record](AUTHORIZATION.md), accounting
  domain and required protection profile. Bind referenced records by exact
  identity, revision and digest, even if stored out of line. A missing
  security record is a validation failure. Native-only is an explicit type.
- Keep [canonical metadata](../../packages/services/storage/src/format.rs),
  [allocation index](../../packages/services/storage/src/allocation.rs),
  [directory](../../packages/services/storage/src/directory.rs) and
  [extent](../../packages/services/storage/src/extent.rs) validation.
  Check bounds before addition, multiplication, alignment or slicing.
  Every logical byte below EOF maps exactly once to verified data or an
  explicit zero hole. Reject gaps, overlaps, cycles, cross-volume pointers
  and references into reserved space. Initialize new bytes and tail padding.
  Verify complete padded images and [whole extents](../../packages/services/storage/src/file.rs)
  before returning even a subrange. A checksum detects corruption. Hostile
  media require [keyed authentication](PROTECTION.md).

## Space is reserved before any change

Use the volume block size for physical accounting and bytes for logical
accounting. All sums use checked arithmetic. Each physical block belongs
to exactly one of the following classes at an observation point.

| Class | Counting rule |
| --- | --- |
| Fixed | Headers, root slots and dedicated maintenance reserve excluded from user capacity |
| Live | Current data, metadata, security records, tags, key envelopes, allocation and quota records, including padding |
| Retained only | Blocks absent from live state but pinned by a valid fallback root, snapshot, open reader or migration |
| Reserved | Previously free blocks held for in-flight data, metadata, accounting, audit and publication |
| Quarantined | Unresolved allocations or bad ranges withheld from reuse |
| Free | Validated unreferenced blocks available for reservation |

The classes sum to the admitted geometry. A live block also pinned by an
old root counts once as live. Report pin counts separately. A failed live
block fences the volume until recovery resolves its ownership. Never mark
a reachable range free. Reclamation checks every retained graph and reader
before a separate committed allocator change. Reserve capacity for recovery
even when ordinary allocations fail.

Charge logical EOF including holes once per file to its dataset and
responsible principal. Charge actual rounded physical footprint, including
metadata and retained bytes, to a durable billing owner. Give common volume
overhead a bounded system account. Keep independent object-count and
metadata limits. Changes of billing owner need explicit consent and space
in the destination. A rename or UID change alone cannot transfer debt.
Forbid shared clone blocks until ownership and release rules are reviewed.

Reserve worst-case raw data, padding, authentication and all successor
metadata alongside the old generation. Check both logical and physical
limits at principal, dataset and volume scopes. Return quota exhaustion
for a limit and space exhaustion for insufficient allocatable blocks.
Convert reservations to actual charges atomically and release the balance.
For example, a 64 KiB file with a 48 KiB hole and 16 KiB of data stored in
two 4 KiB blocks costs 64 KiB logical and 8 KiB of payload allocation,
plus metadata and protection overhead. Replacing it must budget the new
blocks before crediting the old ones.

## Authorized publication

[StorageTransaction](../../packages/services/storage/src/transaction.rs)
already groups object, allocation and ID allocator participants.
[Copy-on-write publication](../../packages/services/storage/src/cow.rs)
flushes metadata before replacing the inactive superblock.
[BlockVolume](../../packages/services/storage/src/block.rs) supplies the
exact-block boundary. Extend these contracts for the complete record set
below. Do not add an independent commit log or a second root selector.

The existing `StorageTransaction::publish` checks a plan and returns a
receipt. The [file commit path](../../packages/services/storage/src/file.rs)
checks authority when consuming a participant in
`commit_transaction_authorized`. GigaFS additionally requires the full
authorization decision to remain valid through the durable transition.
Receipt consumption by itself cannot establish that ordering.

1. Pin one selected root. Authorize the full operation against its old
   state, including both parents, any replaced target and security changes.
   Bind request ID, caller, capability lineage, expected revisions and all
   [live epochs](BOUNDARIES.md). Serialize writers per volume. Preflight
   bounded participant slots, space, audit capacity and response storage.
2. Prepare successors privately. Write only into disjoint reservations.
   Read back and verify data, then flush. Stage and verify the metadata
   closure including names, lengths, ACLs, labels, allocation, ID frontier,
   quotas, protection descriptors and required audit intent. Flush again.
   A conditional change validates against the predecessor, never against
   the rights it is about to grant.
3. Under the same serialization fence used by revocation, recheck sender,
   permissions, revisions and device session. If withdrawal won, discard
   preparation. Otherwise hold the decision stable through publication.
   Require a qualified atomic replacement of the inactive root and durable
   flush. An ordinary block write cannot substitute for that guarantee.
4. Bind any required external freshness commitment to that exact durable
   root before releasing a successful result. Consume matching participant
   receipts once, expose all successors together, settle quotas and deliver
   the audit outcome. If the operation won the fence, later withdrawal
   prevents future use without undoing the durable change.

## Interrupted operations

| Last known event | Required behavior on reopen |
| --- | --- |
| Failure before root replacement was issued | Keep the committed predecessor. Ignore private images, even if every digest passes. Reconcile abandoned reservations from validated reachability. |
| Replacement attempted, flush uncertain, device removed or acknowledgement lost | Poison the session. Return outcome unknown, quiesce users and recover from fresh reads. Resolve the original transaction ID before any retry. |
| Durable root ahead of a required external freshness record | Freeze ordinary access. Only a reviewed reconciliation proof may complete the interrupted binding. Never advance the trusted record from a disk claim alone. |
| Durable result, client did not receive it | Report the authenticated committed outcome on exact retry if available. Otherwise require reconciliation. Never blindly reapply. |

## Read-only selection before service

1. Reacquire owner-approved inspection authority for the exact medium.
   Bound header reads, geometry, versions and required algorithm identifiers
   before allocating. Reject unknown incompatible features, critical
   records or unknown security semantics, including on read-only export.
   A recognized read-only-compatible extension permits inspection only if
   all relevant validation remains available. Never reinterpret a newer
   unsupported volume as an older writable one.
2. Validate each published candidate independently using
   [reachable-state recovery](../../packages/services/storage/src/recovery.rs).
   Validate full graph bounds, digests, authenticated bindings where
   required, object uniqueness, edges, child generations, allocation,
   ID frontier, quota reconstruction and security completeness. Enforce
   work and scratch limits. Never combine trees or accept an orphaned
   staging record. The existing pair selector requires identical roots at
   equal generations or adjacent generations for a distinct valid pair.
3. Select only a complete authorized candidate. A sole valid fallback must
   also meet owner freshness requirements. Inconsistent pairs, no valid
   graph, unresolved rollback or incomplete protection require quarantine.
   Diagnostic inspection never authorizes automatic repair or a downgrade.
4. Treat reachability as evidence of state only. Follow the separate
   [authority checkpoint and recovery guard](../../packages/services/storage/src/authority_checkpoint.rs)
   for authenticated owner-approved grants and anti-replay state.
   Revalidate current policy, retire old handles and issue fresh bindings.
   Require separately authorized preview and validation for repair or
   restore. Operational rollback cannot lower committed security floors.


## Inspecting a borrowed image

`GigaFsImageView` accepts an immutable in-memory slice with a canonical volume
header at byte zero. The declared block count times block size must equal the
slice length. A caller supplies one exact block-sized output slice.
A wrong-sized output or out-of-range block leaves it untouched. The existing
superblock decoder can inspect either copy. Use `inspect_superblocks()` to get
independent primary and secondary results in the header's declared slot order.
A valid result remains available when the other copy has an unsupported version.
The report leaves generation selection to the caller and conveys inspection
results only. It grants no activation, mount, or write authority.

Use `metadata_report()` to get the validated block size, block count, exact
byte extent, both declared slot addresses, and both typed outcomes in one
caller-owned value. It reads the two canonical record prefixes and requires
no scratch buffer or allocation. It exposes neither directory names nor
display labels. The hosted example starts its output with these diagnostic
lines for the synthetic five-block image:

```text
block_size=4096 block_count=5 extent_bytes=20480
primary block=1 error=Metadata(UnsupportedVersion)
secondary block=4 generation=2
```

The output is an example presentation. Consumers can use the typed report
directly. The report does not validate the rest of the image or select a
generation.

The [hosted in-memory example](../../packages/services/storage/examples/gigafs_in_memory.rs)
builds a synthetic image and reads its final block. The view borrows memory
without allocating or issuing I/O. Gigakernel and EFI require separate target
and owner integration evidence.

## Storage build and adapter boundaries

The [Storage manifest](../../packages/services/storage/mrml.toml) selects
Crypto's `core` profile, Kernel, namespace ordering, block-provider v1, and
filesystem v3. Kernel adds package-format and the GUI surface interface.
USB and model CPU are test-only Storage dependencies. The FAT32
`hosted_volume_fixture` dependency is also test-only and limited to Windows
and Linux. The [namespace ordering library](../../packages/libraries/gigafs-namespace-order/mrml.toml)
has its own dependency-free target graph.

| Target | Existing entry and evidence |
| --- | --- |
| Windows x86-64 | MRML Windows release builds of Storage and the hosted [inspector component](../../packages/services/storage/examples/mrml.toml). The ordinary synthetic inspector and the `childfixture`, `extentfixture`, and `zstdfixture` profiles have hosted developer receipts. |
| Linux x86-64 | The corresponding MRML Linux release builds and synthetic workflows have hosted receipts on non-root Debian. |
| Gigakernel | Storage is declared for MRML and consumed by [service-image](../../packages/system/service-image/mrml.toml). Prior no-default Storage and extent consumer checks on `x86_64-unknown-none` produced a library and an ELF relocatable object. That probe leaves installed-image linkage and execution untested. |
| EFI x86-64 | The Storage manifest projects UEFI. Prior `x86_64-unknown-uefi` Storage and extent consumer checks produced a library and a COFF object. A separate synthetic image/inventory fixture reached PE32+ link and import inspection. The [bootloader manifest](../../packages/system/bootloader/mrml.toml) declares no Storage service dependency. EFI execution and device integration remain untested. |

The [Storage crate](../../packages/services/storage/src/lib.rs) is
`no_std`. Its UEFI configuration excludes the supervised mount and
filesystem provider launch modules. The hosted [inspector](../../packages/services/storage/examples/gigafs_inspect.rs)
owns its `std::io` adapter, and the examples manifest selects Zstandard only
for `zstdfixture`. These boundaries allow the other profiles to share
Storage without taking the hosted I/O adapter or codec.

The namespace queries used by the child recipe live in the same `no_std`
Storage library. `locate_binding_in_view` resolves one stable ID,
`ancestry_path` writes directory bindings into caller-owned rows, and
`locate_bindings_in_view` writes one result per requested ID into
caller-owned slots. The `childfixture` profile builds a Windows/Linux
example. Its CLI and subprocess tests are hosted consumers of Storage.
The subprocess tests require an explicitly selected hosted executable.

The existing freestanding and EFI extent probes exercise logical extent
reporting. The isolated picker probes exercise the separate ordering
library.

### Compile the Storage namespace probe for UEFI

The hosted examples manifest registers Windows and Linux executables.
The namespace probe uses the UEFI-projected Storage library directly
and does not require a new executable target in that manifest.

The compile receipt used source commit
`81392531bdfe9573a24a545965c24af8ca9f5f57` and pinned Oracle 6 r2
(rustc `725c06fe9f32c87125361fadd06faa19be82ee0a`). Use the same target
and toolchain for all eight archives. Compile each manifest's Rust
library root with `--edition 2024 --target x86_64-unknown-uefi
--crate-type rlib -C panic=abort -D warnings`. Use no feature flags.
Write the archives into one directory and pass that directory with
`-L dependency=<dir>`. Supply the archives in this order:

| Archive crate | Direct externs |
| --- | --- |
| `mrml_crypto` (core profile) | None |
| `mrml_gigafs_namespace_order` | None |
| `mrml_interface_gui_surface_v1` | None |
| `mrml_interface_storage_block_provider_v1` | None |
| `mrml_interface_storage_filesystem_v3` | None |
| `mrml_package_format` | Crypto core |
| `mrml_kernel` | Crypto core, package format, GUI surface v1 |
| `mrml_storage` | Crypto core, namespace ordering, Kernel, block-provider v1, filesystem v3 |

Save the following as `namespace_probe.rs` inside the archive directory.
It calls both queries through a borrowed model and caller-owned slices.

~~~rust
#![no_std]
use mrml_storage::{GigaFsModelError, GigaFsNestedModel, StorageName, StorageObjectId, StorageObjectKind, VolumeId};

pub fn query(
    model: &GigaFsNestedModel<2, 2>,
    view: StorageObjectId,
    directory: StorageObjectId,
    targets: &[StorageObjectId],
    ancestry: &mut [(StorageName, StorageObjectId)],
    bindings: &mut [Option<(StorageObjectId, StorageName, StorageObjectKind)>],
) -> Result<usize, GigaFsModelError> {
    let depth = model.ancestry_path(view, directory, ancestry)?;
    model.locate_bindings_in_view(view, targets, bindings)?;
    Ok(depth)
}

pub fn run_fixture() {
    let mut model = GigaFsNestedModel::<2, 2>::new(VolumeId::new([1; 16]).unwrap()).unwrap();
    let root = model.root();
    let directory_name = StorageName::new("reports").unwrap();
    let file_name = StorageName::new("alpha").unwrap();
    let directory = model.create(root, directory_name, StorageObjectKind::Directory).unwrap();
    let file = model.create(directory, file_name, StorageObjectKind::File).unwrap();
    let mut ancestry = [(file_name, root); 1];
    let mut bindings = [None; 2];
    assert_eq!(query(&model, root, directory, &[file, file], &mut ancestry, &mut bindings), Ok(1));
    assert_eq!(ancestry, [(directory_name, directory)]);
    assert_eq!(bindings, [Some((directory, file_name, StorageObjectKind::File)); 2]);
}

#[test]
fn namespace_query() {
    run_fixture();
}
~~~

From that directory, compile and inspect just the object:

~~~sh
rustc --edition 2024 --target x86_64-unknown-uefi --crate-type lib --emit obj -C panic=abort -D warnings -L dependency=. --extern mrml_storage=libmrml_storage.rlib namespace_probe.rs -o namespace_probe.obj
llvm-readobj --file-headers namespace_probe.obj
~~~

The recorded result was an AMD64 COFF relocatable with SHA-256
`b5ca7bce9c5e152b926bf6d004e08e416480f2661ff97d75751b443319c58112`.
This was object compilation only. The object was never linked into
an EFI image, booted, or run. Separately, the source's `namespace_query`
hosted test passed 1/1 on pinned Windows.

The remaining adapter step for Gigakernel or EFI is an owner-supplied
[`GigaFsReadAt`](../../packages/services/storage/src/gigafs_image_reader.rs)
source with a stable exact extent and caller-owned scratch. The owner
must define the source lifetime and distinguish short transfers from
provider errors. For EFI, first qualify a read-only consumer of already
admitted bytes during boot services. Any reader after
`ExitBootServices` needs an independently retained source and lifetime.

## Hosted file inspector

Build the registered opt-in [`gigafs-inspect` tool](../../packages/services/storage/examples/mrml.toml)
with the pinned hosted compiler. Its only direct project dependency is Storage.

```sh
mrml build org.mrml.tool.gigafs-inspect
gigafs_inspect --help
gigafs_inspect SYNTHETIC_IMAGE
gigafs_inspect --memory SYNTHETIC_IMAGE
```

Run the resulting executable from the build output. Both modes share the
same report code. The default seeks over the regular file. The memory mode
loads the same bounded fixture and seeks over a memory cursor.

Use an unchanged synthetic regular file. The input limit is 1 MiB inclusive.
The inspector checks the open file's extent, reads the header and two
superblock prefixes at bounded offsets, then rechecks the file length.
A bad header, extent mismatch, or size refusal produces an error on stderr
and no report. An unsupported superblock copy appears as an independent
error in the report with the other copy's result intact. Successful output
uses three LF-terminated lines in the order shown above. The command opens
the input for reading and reports metadata without choosing a generation.

### Read file bytes from a digest-pinned offline image

Build the same hosted inspector. Supply the expected SHA3-256 from an
independently trusted source, then choose the image-local object ID and
exact byte range.

~~~sh
gigafs_inspect --offline-read SHA3_256 OBJECT OFFSET LENGTH IMAGE
~~~

Use a regular image file of at most 1 MiB. The inspector captures the full
image in memory, checks its digest, and recovers the reachable files from
that same immutable byte array. The selected object must be a file in the
recovered graph. A request is limited to 64 KiB and must fit through
logical EOF. The command verifies the complete contents of each
intersecting data extent and emits raw bytes, with zero bytes for holes.
Redirect stdout when inspecting binary data. A refusal emits a diagnostic
on stderr and leaves stdout empty.

The digest identifies the caller-selected offline bytes. This mode
supplies no mounted file grant and uses no device or provider session.
Its fixed recovery budget is 32 allocation records, 16 entries per
directory, 16 extents per file and 16 reachable objects. An image that
exceeds the recovery budget is refused.

### Caller-supplied random access

`GigaFsImageReader` accepts a caller-owned `GigaFsReadAt` and an exact byte
extent. Each request is bounded and makes one source call. The reader reports
a short transfer separately from a source error or an invalid byte count.
Full-block reads take a separate caller-owned scratch slice and publish to
the output only after an exact transfer. Superblock inspection reads the
canonical prefix and preserves the existing decoder and digest checks.

The hosted inspector supplies a regular-file source. Its unchanged-input
requirement remains in force because a length check cannot detect concurrent
same-size edits. A future Gigakernel or EFI owner would supply a stable,
admitted source, extent and scratch. This interface grants no device access
and establishes no boot, recovery or runtime support.

### Bounded byte ranges

`read_range_exact` takes a byte offset, an output slice of at most one
logical block, and separate scratch of at least that length. A range may
cross a block boundary. Overflowing or out-of-extent ranges are refused
before reading. An empty range at or within the extent performs no read.
A short transfer or source error may alter scratch and leaves output intact.

The opt-in [range check](../../packages/services/storage/examples/gigafs_range_check.rs)
uses the same synthetic five-block image through memory and regular-file
adapters. Build it with the hosted Storage archive in the same way as
`gigafs_inspect`, then pass the synthetic image path. The example deliberately
limits one source transfer and injects one source error in both adapters.

### Size scratch and handle read refusals

Start with an immutable owned byte array or slice. Implement
[`GigaFsReadAt`](../../packages/services/storage/src/gigafs_image_reader.rs)
over that slice with a checked offset and copy only the available bytes.
Report the actual count copied. Pass the array's exact byte length to
`GigaFsImageReader::new`. The reader checks that the decoded geometry
accounts for that entire extent. Use its validated `header().block_size()`
to check the caller's memory budget before choosing an operation.

| Operation | Caller buffer requirement |
| --- | --- |
| `read_range_exact` | Output length is the request size, at most one logical block. Scratch must cover the output length. An empty range at or before the extent needs neither buffer. |
| `read_block_exact` | Output is exactly one logical block. Scratch holds at least one logical block. |
| `inspect_root_directory` | Scratch holds the larger of `SUPERBLOCK_BYTES` and `DIRECTORY_METADATA_BYTES`. The same prefix serves both reads. |
| `inspect_root_entries::<N>` | Scratch holds one full logical block. Choose `N` separately as the maximum number of entries the caller is prepared to retain. The reader also enforces its one-block format limit. |

For example, an eight-byte range needs eight bytes of scratch even if it
crosses a block boundary. On a 4096-byte geometry, use 4096 bytes of scratch
and 4096 bytes of output for a full-block read. The scratch and output
slices are separate. Reuse the scratch on later calls and consume output
only after success.

- `Image(WrongBufferLength)` is a local sizing refusal. Check the output
  shape and supply sufficient scratch before retrying. Root entry inspection
  wraps this result in `GigaFsRootEntriesError::Read`.
- `Image(InvalidExtent)` or `Image(BlockOutOfRange)` requires checking
  the request or the supplied extent. Increasing scratch alone cannot
  resolve it.
- `ShortRead { expected, actual }` is an incomplete transfer into scratch
  after the request passed preflight. Preserve both counts in diagnostics.
  `Source(error)` retains the adapter's error. `InvalidReadCount` means
  the adapter reported more bytes than the supplied slice could hold.
- `EntryLimit` concerns row capacity or the one-block format limit.
  Increasing scratch cannot increase either limit.

Block and range reads leave output intact on each refusal or failed
transfer. A transfer can modify scratch before returning an error, so
treat the scratch prefix as temporary data. The reader returns no partial
directory result. To migrate a range caller that currently reads directly
into its destination, treat that slice as output, supply separate scratch,
and map local sizing errors separately from short source transfers. The
[inspector's synthetic tests](../../packages/services/storage/examples/gigafs_inspect.rs)
exercise that distinction and the root prefix scratch checks.

### Inspect a root directory prefix

`gigafs_inspect [--memory] --root-primary IMAGE` inspects the root directory
prefix named by the primary slot. Use `--root-secondary` for the other slot.
The call reads the header, the explicitly requested superblock and one root
prefix. It checks that the decoded directory has the superblock's root ID and
no parent. It does not visit entries, padding or allocation metadata.

The portable `inspect_root_directory` method runs at most two reads after
the header and reuses scratch large enough for either canonical record
prefix. A short scratch slice is refused before any additional source call.
A future Gigakernel or EFI adapter must supply an admitted stable extent,
byte reads at the exact offsets and caller scratch. This evidence concerns
diagnostic records only and supplies no activation or volume recovery decision.

### Inspect immediate root entries

`gigafs_inspect [--memory] --entries-primary IMAGE` decodes immediate root
entries in stored order. Use `--entries-secondary` to choose the other slot.
The hosted example limits output to eight entries and prints only ordinal,
object ID and kind. The portable call uses a caller-controlled record capacity
and one block of caller scratch. It refuses multiblock entry extents, overlap
with the header, superblocks, root metadata or allocation metadata, and a
declared entry count above the configured limit before reading the entries.

The read path reuses the existing directory image decoder and its format and
digest checks. It checks the decoded count against the root prefix and returns
typed records only after decoding succeeds. The header plus the selected
superblock, root prefix and one entries block are the only reads. It does not
follow children, select a generation, or supply mount or recovery authority.

### Report a digest-pinned root prefix

Use the whole-image SHA3-256 from an independent source and select the slot
explicitly.

    gigafs_inspect --offline-root SHA3_256 primary IMAGE
    gigafs_inspect --offline-root SHA3_256 secondary IMAGE

The command verifies the bounded image copy before reporting the selected
slot, root object ID, generation, and entry count. A digest mismatch exits
with status 1 and empty stdout.

For a renamed copy of the expected image, keep the SHA3-256 from the
original receipt and pass the new path.

    gigafs_inspect --offline-root SHA3_256 primary renamed.img

The pin follows the image bytes. If a different image is supplied at the
original path, the same pin yields `image SHA3-256 does not match` on stderr,
exit status 1, and empty stdout.

### Page through a digest-pinned offline root

Run the following against a synthetic regular image of at most 1 MiB. Obtain
the expected whole-image SHA3-256 independently and reuse it for every page.

    gigafs_inspect --offline-entries-page SHA3_256 primary start IMAGE
    gigafs_inspect --offline-entries-page SHA3_256 primary TOKEN IMAGE

Replace TOKEN with the value after next=. The last page prints next=none.
Use the same slot and image on every invocation. Each invocation validates
the digest of its bounded memory copy before decoding the selected root.
Up to four rows are printed per page, in stored order with absolute ordinals.
The existing eight-entry total limit still applies. Refusals exit 1 with a
diagnostic on stderr and no page on stdout. The digest pins the supplied bytes
and the command reads only immediate root records.

### Inventory a boot pair from binary stdin

Use the hosted inspector and a prepared 2,494,464-byte regular image. Set
the pin to the expected 64-digit SHA3-256 from a separate fixture receipt.
For the verified generation-5 rehearsal image the pin is
`f7b1885c0685183886bf78fcd0b5237eeea30bcfe225d6c54e424077535f175c`.
The whole-image pin is required. The caller supplies one binary image,
closes stdin to signal EOF, and sets the timeout.

On Debian, set `PIN` and `IMAGE` and run the inspector from the build output.

~~~sh
timeout 15s ./gigafs_inspect --offline-boot-volume-stdin "$PIN" < "$IMAGE"
~~~

On Windows, use PowerShell 7 or later for ProcessStartInfo.ArgumentList. Set `$inspect` to the built executable, `$image` to the
prepared image, and `$pin` to the expected digest. Use the child process's
binary stdin stream. A PowerShell text pipeline can change image bytes.
The transfer and process exit each have a separate 15-second wait.

~~~powershell
$start = [Diagnostics.ProcessStartInfo]::new($inspect)
$start.UseShellExecute = $false
$start.RedirectStandardInput = $true
$start.StandardInputEncoding = [Text.UTF8Encoding]::new($false)
$start.ArgumentList.Add('--offline-boot-volume-stdin')
$start.ArgumentList.Add($pin)
$source = [IO.File]::OpenRead($image)
try {
    $child = [Diagnostics.Process]::Start($start)
    try {
        if (!$source.CopyToAsync($child.StandardInput.BaseStream).Wait(15000)) {
            throw 'Image transfer timed out'
        }
        $child.StandardInput.Close()
        if (!$child.WaitForExit(15000)) { throw 'Inspector timed out' }
        if ($child.ExitCode -ne 0) { throw 'Inspector refused the input' }
    } finally {
        if (!$child.HasExited) {
            $child.Kill()
            $child.WaitForExit()
        }
        $child.Dispose()
    }
} finally {
    $source.Dispose()
}
~~~

Success prints four lines with the image size and digest, the root generation
marked `verification=bytes-only`, and one record each for `KERNEL.mrp` and
`SYSTEM.mrs`. A refused input exits 1 with a diagnostic on stderr and empty
stdout. The report establishes byte integrity for the supplied image. It
provides no native volume access, signature verification, or boot authority.

#### Reproduce the trailing-byte refusal

Use the same 2,494,464-byte image and its independently recorded SHA3-256 pin.
Feed the image followed by one byte (`0x01`), then close stdin. Append the byte
to the stream so the source image stays intact. Record the source file's
SHA-256 before and after the run and require equality.

On Debian, use the same `PIN` and `IMAGE` as above. Write the two output
streams to separate files in a fresh scratch directory.

~~~bash
before=$(sha256sum -- "$IMAGE") || exit 1
rc=0
{ cat -- "$IMAGE" && printf '\001'; } |
  timeout 15s ./gigafs_inspect --offline-boot-volume-stdin "$PIN" \
    >trailing.stdout 2>trailing.stderr || rc=$?
after=$(sha256sum -- "$IMAGE") || exit 1
test "$before" = "$after" && test "$rc" -eq 1 &&
  test ! -s trailing.stdout &&
  printf '%s\n' 'gigafs_inspect: trailing bytes after boot-volume image' |
    cmp - trailing.stderr
~~~

On Windows, use the PowerShell 7 binary-stdin example above. Record the
source hash with `(Get-FileHash -LiteralPath $image -Algorithm SHA256).Hash`
before starting and again after disposing `$source`. Redirect stdout and
stderr separately before starting the child and start both asynchronous reads
immediately after launch:

~~~powershell
# Before starting the child.
$start.RedirectStandardOutput = $true
$start.RedirectStandardError = $true

# Immediately after starting the child.
$stdout = $child.StandardOutput.ReadToEndAsync()
$stderr = $child.StandardError.ReadToEndAsync()
~~~

After the image copy succeeds, insert
`$child.StandardInput.BaseStream.WriteByte(1)` immediately before
`$child.StandardInput.Close()`. Keep the transfer and exit timeouts. After
the child exits, require exit 1, an empty `$stdout.GetAwaiter().GetResult()`,
and exactly this diagnostic followed by a line ending in
`$stderr.GetAwaiter().GetResult()`:

~~~text
gigafs_inspect: trailing bytes after boot-volume image
~~~

Require that both source hashes match. This subprocess check verifies
input framing and output handling for the offline byte inventory.

#### Compare separately recorded member digests

Keep the whole-image pin and obtain both member SHA3-256 pins from a separate
receipt. Pass them in `KERNEL.mrp`, then `SYSTEM.mrs` order. The verified
generation-5 rehearsal used these member pins.

| Member | SHA3-256 |
| --- | --- |
| `KERNEL.mrp` | `df31639fc996ed9782bb6d751bb3dad3dafb2e463a977fb1d39494478767445e` |
| `SYSTEM.mrs` | `dae8b462176c55486c85c522fed60a6d0e4c7d94f5e2555d804c0e578d6accb4` |

On Debian, set `KERNEL_PIN` and `SYSTEM_PIN` from the member receipt, then run:

~~~sh
timeout 15s ./gigafs_inspect --offline-boot-volume-stdin "$PIN" \
  --expect-members "$KERNEL_PIN" "$SYSTEM_PIN" < "$IMAGE"
~~~

On Windows, set `$kernelPin` and `$systemPin` from the same receipt. Add
these arguments immediately after `$start.ArgumentList.Add($pin)` in the
binary-stdin example, then run the rest of that example unchanged.

~~~powershell
$start.ArgumentList.Add('--expect-members')
$start.ArgumentList.Add($kernelPin)
$start.ArgumentList.Add($systemPin)
~~~

The inspector checks the whole-image pin before recovery and compares the
two observed member digests before printing the inventory. A wrong member
pin exits 1 with empty stdout and a member-specific diagnostic on stderr.

~~~text
gigafs_inspect: SYSTEM.mrs SHA3-256 does not match
~~~

Without `--expect-members`, the same four-line inventory reports the observed
member digests. With both pins matching, its output is byte-identical.
The Windows and non-root Debian qualification of `e445edc37` recorded both
success cases with stdout SHA-256
`d68f6764d68db72e8511e3ec43826a94f784e493de9b7681e31b72f17ee16abc`
and separate empty-stdout refusals for each wrong member.

#### Create the exact rehearsal image before replay

The hosted inspector consumes images. The existing create-new writer for
this 2,494,464-byte pair is an ignored Storage test. Use the matching hosted
Storage test harness and the two exact artifacts retained from the local
rehearsal. This recipe assumes you already have those inputs. In a
fresh, operator-controlled local scratch directory with ordinary regular
files and directories, arrange these inputs relative to the working directory.

| Input | Bytes | SHA3-256 |
| --- | ---: | --- |
| `target/gigafs-disposable-kernel-v1/kernel.mrp` | 2,346,054 | `df31639fc996ed9782bb6d751bb3dad3dafb2e463a977fb1d39494478767445e` |
| `target/gigafs-single-run-v1/SYSTEM.mrs` | 98,816 | `dae8b462176c55486c85c522fed60a6d0e4c7d94f5e2555d804c0e578d6accb4` |

Prepare an empty `target/gigafs-bounded-extents` inside that directory.
On Windows run the following with the path to the hosted test executable.
On Debian use the corresponding executable without `.exe`.

~~~text
storage-tests.exe --ignored --exact offline_image::boot_sized_fixture::create_retained_boot_pair_image_without_extraction
~~~

The selector checks both input pins before creation, writes and syncs one
`target/gigafs-bounded-extents/creation-only.img`, checks that a second
create-new open refuses, and compares the readback to the encoded bytes.
Windows and Debian qualification produced the same SHA-256
`76d00e32f3b0a27407aca67ad7415909de4d04284ff2c1d73a155b1f9cda61be`.
Feed that output to the binary-stdin example above using the independently
recorded rehearsal SHA3-256. This is a fixed fixture workflow in controlled
scratch. It supplies no generic hosted writer, native volume access, or boot
authorization.

### Reproduce the synthetic offline images

The hosted inspector's test harness generates the images into the worktree's
target directory. Build the harness with the pinned host Rust compiler and the
same release Storage and Crypto core archives as the inspector. In the command
below, set HOST_LIB to target/mrml-native/linux/release or
target/mrml-native/windows/release. On Windows, use the Oracle setup's linker.
Use a .exe suffix for the Windows harness. On Linux also pass
`--extern mrml_runtime=HOST_LIB/libmrml_runtime.rlib`.

    rustc --edition 2024 --test -C panic=abort -Zpanic-abort-tests -D warnings -L dependency=HOST_LIB --extern mrml_storage=HOST_LIB/libmrml_storage.rlib --extern mrml_crypto=HOST_LIB/libmrml_crypto__core.rlib packages/services/storage/examples/gigafs_inspect.rs -o target/gigafs-fixtures

Run only the selector for the image you need. Use the emitted fixture path,
or the newly created target/gigafs-offline-*.img for the sparse selector.

| Selector | Image | Bytes | SHA3-256 |
| --- | --- | ---: | --- |
| root_report_uses_the_explicit_copy_with_its_own_root | Dual root copies | 32768 | d8f326ff4f01db2bd9871751bf136ee7e9b16e61d87918371d0ff38e5257e4f3 |
| root_entries_report_encoded_order_and_enforce_the_eight_row_limit | 0.img | 24576 | 844070e9fa4fb314a336a429af4f525266449f0f48279cf90845334c3ed3a80e |
| root_entries_report_encoded_order_and_enforce_the_eight_row_limit | 4.img | 24576 | 0af4cafd59f582e291153c6cf0640f4495ce640e5d918f016b541a9c18246235 |
| root_entries_report_encoded_order_and_enforce_the_eight_row_limit | 8.img | 24576 | 140b43bd904ef683862052d34f43b4489e1f7857f0cb1ce62f2c46fe8980a2d5 |
| root_entries_report_encoded_order_and_enforce_the_eight_row_limit | 9.img, over the report limit | 24576 | a69802f8eb375908ae29eead50f91cece12354755cc8d16f71739161422df9f1 |
| offline_sparse_read_checks_empty_and_exact_eof_ranges | Object 7 with a logical hole | 45056 | c8d571d19289a3d3b5117f6824236dc7bd8c61ee8f4c25c37e7c77f54a43f28e |

    target/gigafs-fixtures --exact SELECTOR --nocapture
    openssl dgst -sha3-256 IMAGE
    gigafs_inspect --offline-root SHA3_256 secondary IMAGE
    gigafs_inspect --offline-entries-page SHA3_256 primary start IMAGE
    gigafs_inspect --offline-read SHA3_256 7 4094 4103 IMAGE

Use the matching image and digest for each command. The pin identifies the
bytes of a generated test image and carries no access rights. The images stay
in local test output.

#### Create and inspect an image from your own payload

From the worktree root, prepare an ordinary local `target/gigafs-single-file`
directory with a regular `payload.bin` containing 1 to 4,096 bytes. Use a
fresh scratch directory and leave `candidate.img` absent. With the hosted
inspector test harness above, run this exact ignored selector on either host
(append `.exe` to the executable name on Windows).

~~~text
target/gigafs-fixtures --ignored --exact write_single_file_offline_image --nocapture
~~~

The writer creates and syncs `target/gigafs-single-file/candidate.img` once.
It refuses an existing destination. The image is 40,960 bytes and contains
one regular file named `candidate.bin` with image-local object ID 7.

Use the hosted inspector built above. Set `PIN` to the 64 hex digits from
the whole-image SHA3-256 and `LENGTH` to the byte length of `payload.bin`.
The final command writes the original bytes to stdout for binary comparison.

~~~text
gigafs_inspect --entries-primary target/gigafs-single-file/candidate.img
openssl dgst -sha3-256 target/gigafs-single-file/candidate.img
gigafs_inspect --offline-read PIN 7 0 LENGTH target/gigafs-single-file/candidate.img
~~~

To check EOF, use `LENGTH` as the offset and `0` as the read length. It exits
0 with empty stdout. A one-byte read at that offset is refused.
This workflow uses ordinary files in controlled scratch and the inspector's
1 MiB regular-image limit. The digest pins bytes for readback.

On Windows PowerShell 5.1 and PowerShell versions earlier than 7.4, use the
[Windows binary capture example](#verified-windows-offline-reopen) below
instead of `>` for the raw readback. Capture stdout to a fresh file such as
`readback.bin`, keep stderr separate, and compare `readback.bin` with the
original `payload.bin` as bytes. PowerShell 7.4 and later [preserve native
stdout bytes with `>`](https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.core/about/about_redirection#example-7-redirecting-binary-data-from-a-native-command)
when stderr is not merged.

#### Verified Windows offline reopen

Use the Windows fixture harness and inspector built with Oracle 6 r2,
compiler commit `725c06fe9f32c87125361fadd06faa19be82ee0a`, and warnings
denied. In a fresh worktree scratch directory, run the sparse fixture
selector above. Once it exits, set `$image` to the absolute path of the
sole generated 45,056-byte image, and `$inspect` to the inspector path.

~~~powershell
& $fixtures --exact offline_sparse_read_checks_empty_and_exact_eof_ranges --nocapture
# After the fixture exits, set $image to the new target/gigafs-offline-*.img.
$pin = 'c8d571d19289a3d3b5117f6824236dc7bd8c61ee8f4c25c37e7c77f54a43f28e'
$before = (Get-FileHash -LiteralPath $image).Hash
& $inspect --offline-entries-page $pin primary start $image
if ($LASTEXITCODE) { throw 'Offline listing failed' }
$readArgs = "--offline-read $pin 7 4094 4103 " + '"' + $image + '"'
$read = Start-Process -FilePath $inspect -ArgumentList $readArgs -Wait -PassThru `
    -WindowStyle Hidden -RedirectStandardOutput payload.bin -RedirectStandardError read.stderr
if ($read.ExitCode -or (Get-Item read.stderr).Length) { throw 'Offline read failed' }
$expected = [byte[]]::new(4103)
$expected[0] = 65
$expected[1] = 65
for ($i = 4098; $i -lt 4103; $i++) { $expected[$i] = 66 }
$actual = [IO.File]::ReadAllBytes((Resolve-Path payload.bin).Path)
if ([Convert]::ToBase64String($actual) -cne [Convert]::ToBase64String($expected)) {
    throw 'Sparse bytes differ'
}
if ((Get-FileHash -LiteralPath $image).Hash -ne $before) { throw 'Image changed' }
~~~

Independent inspector processes listed `entry=0 object=7 kind=File`
as the sole entry and read two `A` bytes, 4,096 zero bytes, and five
`B` bytes. The retained receipt recorded these SHA-256 values.

| Artifact | SHA-256 |
| --- | --- |
| Fixture harness | `30abe9d8b60126c288b6f21026e229b456245627572e17359f11b8299b6e626e` |
| Inspector | `4487c8844eb3b3aad71d7a216aa13ac6d22823f60597f8423f84500a4fcef8e0` |
| Image before and after inspection | `a2b7e5e180620d19d839ce51e3766960f9b7b043d0a27d3c482426d5e16481c4` |
| Raw readback | `76fa24f38cd737121ae38926ab262bf9cacef8c65e6cc8206ea56daf4630cda2` |

This qualifies read-only inspection of a digest-pinned synthetic image
on Windows. Windows mounting, safe writes, conversion, and boot remain
outside the verified scope.

#### Canonical Windows release build receipt

On signed source `4165d45759f988c56626a760bf1491999100e86c`,
`mrml build org.mrml.tool.gigafs-inspect --target windows --release`
completed with Oracle 6 r2 and the default Windows feature set. The
unsigned executable SHA-256 was
`7017887e87562c292aa751364b4cb24d661cfca9d49c47d7b6da35f769cb654a`,
distinct from the directly linked inspector above
(`4487c8844eb3b3aad71d7a216aa13ac6d22823f60597f8423f84500a4fcef8e0`).

Separate processes using the canonical executable and the same pinned
fixture listed exactly one primary root entry (`entry=0 object=7 kind=File`,
`next=none`) and read 4,103 bytes from object 7 at offset 4,094. The
readback was two `A` bytes, 4,096 zero bytes, and five `B` bytes with
SHA-256 `76fa24f38cd737121ae38926ab262bf9cacef8c65e6cc8206ea56daf4630cda2`.
Both processes exited zero with empty stderr. The executable and image
hashes were unchanged. Authenticode and independent byte-for-byte build
reproducibility remain unverified. The receipt covers offline read-only
inspection. Windows mounting and boot remain outside its scope.

#### Same-image canonical Linux and Windows inspection

On signed input `4165d45759f988c56626a760bf1491999100e86c`,
`mrml build org.mrml.tool.gigafs-inspect --target linux --release`
passed with Oracle 6 r2 on non-root Debian. The Linux inspector SHA-256
was `7f08a898649b6c569bd12b0875b13e22b899ae6ae9d1d5b9e011afa696a92972`.
It used the same retained 45,056-byte image and SHA3-256 pin as the
canonical Windows run above. Separate Linux processes produced the
same sole file entry and byte-identical 4,103-byte sparse payload.
The image SHA-256 remained unchanged, and the Windows executable
and its earlier receipt were reused by exact identity.

#### Fixture writer and boot source boundary

The sparse fixture selector above is the existing disposable image
builder. It creates a new regular file, then writes the bytes from
`gigafs_offline_fixture::image`. The builder uses existing volume,
superblock, directory, file, extent and allocation encoders. Its
single sparse file contains synthetic data. A boot-candidate writer
for arbitrary signed release artifacts and their allocation metadata
remains missing.
[Fixture builder](../../packages/services/storage/examples/gigafs_offline_fixture.rs)
· [Fixture entry point](../../packages/services/storage/examples/gigafs_inspect.rs)

The UEFI loader's `efi_main` reaches `load_kernel_package` in package
boot. That path opens `\EFI\MRML\SYSTEM.RELEASE` and
`\EFI\MRML\KERNEL.PACKAGE` through `load_file` on the loaded
image's device handle via UEFI Simple File System. It checks the
release and package identities and decodes the signed kernel
artifact before the kernel handoff. `kernel_entry` reaches
`normal_boot::enter` with the already placed kernel.
[UEFI loader](../../packages/libraries/uefi/src/main.rs)
· [Kernel entry](../../packages/system/bootloader/src/main.rs)
· [Normal boot](../../packages/system/bootloader/src/normal_boot.rs)

Storage's `OfflineGigaFsImage::open` and `read_file` provide an
existing bounded reader for an immutable digest-pinned snapshot.
The missing handoff is a boot owner that selects the exact GigaFS
data volume, retains bounded immutable reads and scratch, and resolves
the intended artifact binding before supplying bytes to the existing
verification path. The whole-image offline limit also needs to be
checked against actual signed artifact sizes before reusing that API.
The first usable integration must show the selected volume and
artifact identities and verifier acceptance of bytes read from that
volume. The hosted receipt establishes only offline inspection. No
loader source selection, signature check, strict default, or fallback
policy changed in this checkpoint.
[Bounded offline reader](../../packages/services/storage/src/offline_image.rs)

### Run the joined diagnostic workflow

Build `org.mrml.tool.gigafs-inspect` and run the resulting executable's
`--help`. For the same unchanged synthetic image and explicit slot, compare:

```sh
gigafs_inspect --root-primary SYNTHETIC_IMAGE
gigafs_inspect --entries-primary SYNTHETIC_IMAGE
gigafs_inspect --memory --entries-primary SYNTHETIC_IMAGE
```

For immediate entries, the maximum source-read budget is four calls: a
96-byte volume header, a 128-byte selected superblock prefix, a 128-byte
root prefix, and one logical entries block. The hosted mode limits the
entries result to eight records. Unsupported entry formats and count
refusals return an error before printing a report. The report exposes
ordinal, stable object ID and kind. It does not print raw names.

The Windows and Debian developer checks compare the seek and memory reports
using the same fabricated image. A read log verifies each offset and length,
including that the count refusal issues no entries read. The memory mode's
bounded fixture load is separate from the reader's four-call budget.

### Report logical extents from an owned map

~~~sh
mrml build org.mrml.tool.gigafs-inspect --feature-profile extentfixture
gigafs_extent_report --report
~~~

The in-memory example reports data and hole ranges in logical byte order.
The final range stops at logical EOF, excluding block padding.
`ExtentMap::logical_extent` projects a validated map the caller already
holds. It performs no I/O and returns no physical addresses or content
digests. This is a layout report over synthetic metadata.

The in-memory namespace does not provide an ordinary file-write owner.
The write APIs require a verified successor generation, a backend that
constructs and durably stages its data, and an authoritative publication
or transaction receipt before adopting the successor file state.


Use `ExtentMap::logical_extents_in_range` to query a half-open byte range
into caller-owned rows. The query clips the first and last intersecting
extents, preserves logical order and record boundaries, and returns only
offsets, lengths and data/hole kinds. A zero-length request at or before
EOF returns zero rows. Requests past EOF, arithmetic overflow and
insufficient capacity leave all output intact. `Needed` gives the exact
row count for an unchanged map and request. The operation uses at most
two scans of the bounded map and allocates no memory.

Run `gigafs_extent_report --range 4094 4101` to show the portion of the
synthetic map from byte 4094 up to byte 8195. It prints the two-byte data
prefix, the 4096-byte hole and a three-byte final data row. Offsets and
lengths are unsigned decimal byte counts. A valid empty range emits no
rows. An invalid argument, overflow or out-of-bounds request exits with
a diagnostic on stderr and empty stdout. The command reads no file data.

### Run the synthetic compression check

The Windows and Linux Storage examples component has an explicit
`zstdfixture` feature profile for this check.

~~~sh
mrml build org.mrml.tool.gigafs-inspect --feature-profile zstdfixture
gigafs_zstd_capacity
~~~

Run the binary from the build output. It uses fabricated in-memory records
to check exact-capacity decoding, short-scratch refusal, and scratch reuse
between records. It takes no image input. The default inspector build omits
this fixture and its codec dependency.

### Inspect the in-memory child fixture

The opt-in Storage examples component also builds the synthetic child
inventory on Windows and Linux.

~~~sh
mrml build org.mrml.tool.gigafs-inspect --feature-profile childfixture
gigafs_child_inventory --select 2
gigafs_child_inventory --profile 2 6
~~~

Run the binary from the build output. The selection command pages through the
selected synthetic directory and reports its immediate children by stable ID.
The profile command requests metadata presence for one explicit child inside the
fixture's admitted view. Ordinary listings contain no profile metadata. This
example accepts no image input and evaluates no operating-system permissions.

To follow a stable ID from a literal name through a synthetic move, run:

~~~sh
gigafs_child_inventory --lookup-name 2 alpha
gigafs_child_inventory --lookup 2 6
gigafs_child_inventory --ancestry 6 3
gigafs_child_inventory --ancestry-after-move 6 4
~~~

The two lookups report `parent=2 object=6 kind=File`. Ancestry prints
`depth=<ordinal> object=<local_id>` from the root through the selected
object. The first chain is `1, 2, 6`. The second is `1, 3, 8, 6` after
the fixture renames and moves object `6`. Each invocation starts with
a fresh fixture. The second ancestry command performs the move locally.

Capacity includes both the root and selected object. The root query
`--ancestry 1 1` prints only `depth=0 object=1`. A wrong parent
(`--lookup 3 6`), missing ID (`--ancestry 99 4`), or short destination
(`--ancestry-after-move 6 3`) exits with status `1` and empty stdout.

To check the recipe, set `GIGAFS_CHILD_INVENTORY_BIN` to the hosted
executable and run the example's Rust test harness with
`--ignored --exact hosted_navigation_recipe`.

For multiple saved selections, get the sibling's `alpha` ID and
resolve both objects in one call after the fixture move:

~~~sh
gigafs_child_inventory --lookup-name 3 alpha
gigafs_child_inventory --bindings-after-move 1 6 7 6 99
~~~

The four results follow request order. Object `6` appears twice with
parent `8`, object `7` stays under parent `3`, and object `99` is marked
`missing`. Each successful row reports the requested ID, current parent,
and kind. A missing row covers absent objects and objects outside the
selected directory view. The command accepts one to four IDs and supplies
one caller-owned result slot per ID.

The existing [batch lookup model check](../../packages/services/storage/examples/gigafs_in_memory.rs#L656)
counts 11 visited rows for three individual lookups and four rows for the
shared walk on its synthetic fixture. These are row visits, not timings
or a count of ID comparisons.

To refresh saved selections after the same fixture move:

~~~sh
gigafs_child_inventory --compare-bindings 1 6 7 6 99
~~~

The command captures bindings for the requested IDs in the selected view
before and after the local move. Object `6` is `relocated` from parent `2`
to parent `8`; object `7` is `unchanged` under parent `3`. Duplicate IDs
retain their request positions. Parent equality measures relocation and
does not report a rename within the same parent.

A binding absent from either capture produces only the requested ID
and `status=unavailable`. This covers missing objects and objects that
enter or leave the view. Both parents appear only for objects visible
in both captures. An invalid view exits with status `1` and empty stdout.
Use `--ignored --exact hosted_binding_refresh_recipe` with the same
hosted executable setting to check this workflow.

To follow a directory across a rename and move in one invocation, run:

~~~sh
gigafs_child_inventory --navigate-directory
gigafs_child_inventory --navigate-directory --collision
~~~

Run the multi-step inventory example in one process:

~~~sh
gigafs_child_inventory --navigate-directory --walkthrough
~~~

Each stage lists the directory-local generation and immediate entries in
native-name order. Object 11 starts at design/reports, moves to ops/archive,
and returns as design/relocated. Object 12 stays at ops/reports, where it
blocks the final move. The design and ops generations go from 4 to 5 to 6.
The support generation stays at 3. The refused stage repeats the second
stage's rows and generations and ends with the record refusal=AlreadyExists.

The example uses empty synthetic directories and fixture-local IDs. Its
relative paths and generations describe this invocation's in-memory model.


The first command selects the fixture directory by its parent-relative
name, retains its stable ID, then checks the destination binding by both
name and ID. It prints fresh breadcrumbs and two one-entry pages in
native-name order. The `view_directory` and `directory_generation` fields
identify the selected directory and the revision used by its page cursor.
The breadcrumbs and pages come from the same unchanged in-memory model.
These fields are scoped to that invocation's synthetic namespace.
The collision command places a directory at the
destination first, then exits with status 1 and an AlreadyExists
diagnostic. It emits no stdout. Both invocations use only synthetic
in-memory namespace state.

### Linux TCG control for the in-memory COW owner

The [Linux COW probe](../../packages/services/storage/examples/gigafs_linux_cow_probe.rs)
is an opt-in developer fixture. It gives independent READ and WRITE sessions
to the existing Storage owner over eleven inert 4096-byte blocks. The
successor changes four bytes across two blocks. The old pin still serves
the original A and B data with the sparse zero range intact. The new pin
sees the four C bytes. Releasing the old pin permits reclamation, and the
new pin still sees the successor afterward.

On Debian with pinned Oracle 6 r2, use the verified Linux release
dependency directory and the Storage rlib built from the same source.
Build the fixture explicitly from the repository root:

~~~sh
"${MRML_ORACLE6_ROOT}/bin/rustc" --edition 2024 -D warnings -C panic=abort \
  -L "dependency=$providers" \
  --extern "mrml_storage=$storage_rlib" \
  --extern "mrml_crypto=$providers/libmrml_crypto__core.rlib" \
  packages/services/storage/examples/gigafs_linux_cow_probe.rs -o "$fixture_elf"
~~~

Use the shared diskless Debian initramfs TCG recipe used for the offline Gitd
and Compiler probes. Add the ELF and its matching runtime libraries to the
hashed initramfs overlay. Run it with a 32 MiB guest process stack. Use one
TCG vCPU, 384 MiB RAM, serial capture and a 120-second timeout. Use
`-no-user-config -nodefaults -nic none` and attach no guest disks. Require exit
zero, the exact console line below, guest poweroff and QEMU exit. Keep the verified kernel and base initramfs unchanged.

~~~text
MRML_STORAGE_COW original=stable successor=verified retirement=verified
~~~

The exact source in this example passed one offline Debian TCG replay on signed
b97d2820efd2cdce1bcccac55c5a348d016f26f0. It exercised guest-local in-memory
Storage under a Linux ELF process. An MRML PE fixture still needs its own
opt-in entry and result path. Installed mounted storage separately needs
a real owner that can keep a generation immutable across all writers.

### PE COW result fixture replay

Run [check_gigafs_pe_cow.ps1](../../packages/services/storage/examples/check_gigafs_pe_cow.ps1)
with the pinned Oracle 6 r2 installation, the provider archive directory,
the exact Storage archive, and a fresh output directory. For example:

~~~powershell
pwsh -NoProfile -File packages/services/storage/examples/check_gigafs_pe_cow.ps1 -OracleRoot $oracle -Dependencies $providers -StorageArchive $storage -Output $out
~~~

Use the Windows archives and omit switches for the hosted tests. Pass
the UEFI archives and add -Uefi to compile the optional COFF object.
The recipe checks the reviewed Storage and Crypto archive hashes and
prints the executable inputs. Retain the provider build receipts for
the transitive archives in that directory.

The script removes the Linux fixture's single reporting wrapper in
scratch and checks the resulting exercise hash. It never edits the
published fixture. The optional cow-probe-entry feature is local to this
explicit compile. Source, target dependencies and compiler provenance
apply to the replay. Output hashes may vary with build paths.
The runner still needs an admitted sink tied to the current execution.


### Offline ext4 pre-write allocation fixture

From the worktree root, run this Bash recipe as a non-root Linux user
with an existing worktree-local `target` directory and e2fsprogs 1.47.2.
The recipe creates fresh scratch beneath that directory, uses a new 4 MiB
regular image, and leaves the image and stat receipts there. It writes
no payload and does not mount anything.

~~~bash
set -euo pipefail
export LC_ALL=C
umask 077
test "$(id -u)" -ne 0
scratch=$(mktemp -d -- ./target/gigafs-ext4-prewrite.XXXXXXXX)
cd -- "$scratch"
test ! -e held.img
truncate -s 4M held.img
mke2fs -q -t ext4 -O ^has_journal -F -b 1024 -m 0 -N 32 held.img
debugfs -V
sha256sum /usr/sbin/debugfs /usr/sbin/mke2fs /usr/sbin/dumpe2fs /usr/sbin/e2fsck
counts() {
 dumpe2fs -h held.img 2>/dev/null | awk -F: '$1=="Free blocks" {b=$2+0} $1=="Free inodes" {i=$2+0} END {print b,i}'
}
read -r base_blocks base_inodes < <(counts)
debugfs -w -R 'write /dev/null /held' held.img
debugfs -R 'stat /held' held.img > before.stat
cat before.stat
inode=$(awk '/^Inode:/ {print $2}' before.stat)
test -n "$inode"
grep -Eq 'Type: regular' before.stat
grep -Eq 'Size: 0$' before.stat
grep -Eq 'Blockcount: 0$' before.stat
test "$(counts)" = "$base_blocks $((base_inodes-1))"
debugfs -w -R 'fallocate /held 0 3' held.img
debugfs -R 'stat /held' held.img > allocated.stat
cat allocated.stat
test "$(awk '/^Inode:/ {print $2}' allocated.stat)" = "$inode"
grep -Eq 'Size: 0$' allocated.stat
grep -Eq 'Blockcount: 8$' allocated.stat
grep -F '[u]' allocated.stat
test "$(counts)" = "$((base_blocks-4)) $((base_inodes-1))"
printf 'free blocks/inodes: baseline=%s/%s, empty=%s/%s, allocated=%s/%s\n' "$base_blocks" "$base_inodes" "$base_blocks" "$((base_inodes-1))" "$((base_blocks-4))" "$((base_inodes-1))"
debugfs -w -R 'rm /held' held.img
debugfs -R 'stat /held' held.img > cleanup.stat 2>&1
grep 'File not found' cleanup.stat
debugfs -R "testi <$inode>" held.img > cleanup.inode 2>&1
grep 'not in use' cleanup.inode
test "$(counts)" = "$base_blocks $base_inodes"
printf 'free blocks/inodes after cleanup: %s\n' "$(counts)"
e2fsck -fn held.img
sha256sum held.img
~~~

The original non-root Debian WSL run exited zero. The empty regular file
used inode 12 and zero blocks. After `debugfs fallocate`, inode 12 still
had length zero and held four unwritten 1 KiB blocks. Cleanup removed the
path, freed inode 12, restored 4,038 free blocks and 21 free inodes, and
passed read-only `e2fsck`. The reviewed tool hashes and original receipt
inputs were the following.

| Input | SHA-256 |
| --- | --- |
| debugfs | `deb37b9515718738f369dfe0546a50a74fdd7d5837046adac272ef6a3381ccee` |
| mke2fs | `14d64b707e37214aff4568470bb4d908232370684c7eff05465d78116c2c9c67` |
| dumpe2fs | `d5f2ecf4b1c07e77a7940cf8c92329276125de9ad505dc1815ffd84f924958c1` |
| e2fsck | `be1f2c99e0dc73640cffb549da5f3f4b15da0f89e7334c6730feb69eff784571` |
| Original probe script | `f232f24fdf98165256ce92c39b54a0052b5a5c6b0ebbe3bd2e8dd9b47b06a0c2` |
| Original cleaned image | `ab0727004ffa4142e631c5e1027b9ad894ca5ef46c4ca20534f9fd591a6f7d59` |

New images may have different identifiers and timestamps. The observed
result is pre-write allocation and reclamation inside an unmounted
image. Exact pre-write reservation through a Storage-owned runtime
descriptor and durable settlement remain unverified. A live Gitd
grant still requires that owner and settlement path.

### Hosted COW producer and receiver replay

From the worktree root on non-root Debian x86-64, use the following Bash
recipe with an existing local `target` directory. Supply the verified Oracle
6 r2 compiler and a single coherent Debian release provider directory
including its transitive archives. The archive checks identify the exact
retained Kernel, Storage and Crypto inputs. Mixing independently built
provider sets can cause conflicting Crypto crate identities. The recipe
rebuilds only the hosted fixture. It derives the exercise from the
[Linux COW probe](../../packages/services/storage/examples/gigafs_linux_cow_probe.rs)
and makes one substitution in the
[hosted receiver](../../tools/ci/hosted-storage-result-endpoint.rs).

~~~bash
set -euo pipefail
test "$(id -u)" -ne 0
examples=packages/services/storage/examples
out=$(mktemp -d ./target/gigafs-cow-replay.XXXXXXXX)
tr -d '\r' < "$examples/gigafs_linux_cow_probe.rs" > "$out/linux-probe.rs"
tr -d '\r' < "$examples/gigafs_pe_cow_result.rs" > "$out/report.rs"
tr -d '\r' < tools/ci/hosted-storage-result-endpoint.rs > "$out/receiver.rs"
{
    printf '#![no_std]\n'
    awk '!/^fn main\(\) \{ exercise_guest_local_cow\(\); println!\(/' "$out/linux-probe.rs"
} > "$out/cow_exercise.rs"
sed '/^    let record = valid.storage_message(&RECORD);$/c\
    let mut sequence = None;\
    cow_report::exercise_and_report(|record| {\
        sequence = Some(valid.storage_message(\&record));\
        Ok::<(), core::convert::Infallible>(())\
    }).unwrap();\
    let record = sequence.expect("COW producer must deliver a result");
' "$out/receiver.rs" > "$out/combined.rs"
(cd "$out" && sha256sum -c <<'HASHES'
005ab8b0dd946acb61681290cb451fe289f11c49445a5dfbb0398dbe49839b2b  receiver.rs
309e5518f1da44ed4fd19273da2598803ba07ffd709cf05609f5ec0f6c936d36  cow_exercise.rs
6442e9873df5e9751f405840f7a9cf2891ce11fe4dae375a984088aec518adf2  combined.rs
HASHES
)
printf 'Prepared fixture in %s\n' "$out"

r=${ORACLE_RUSTC:?set the path to Oracle 6 r2 rustc}
b=${PROVIDER_DIR:?set the path to the coherent Debian release archives}
"$r" -vV | grep -Fx 'commit-hash: 725c06fe9f32c87125361fadd06faa19be82ee0a'
(cd "$b" && sha256sum -c <<'HASHES'
54acc060988a79dbccd1b500d3171e327b38bbb4eac6ba44743a7d3e068a6ea4  libmrml_kernel.rlib
9b79d181becd41e98f0c981d64e72135959f359033373c58e00117ddf7564824  libmrml_storage.rlib
05a61c712b21b7e778d24c275af6faafc213cc1eb2c0e6a7434428ce8984db6a  libmrml_crypto__core.rlib
4acf49cd48e0e5af99f554d4a7e9370e75b9296c3101f09db45b56e21f6babf8  libmrml_crypto.rlib
HASHES
)
sha256sum "$b"/libmrml_{kernel,storage,crypto__core,crypto}.rlib "$out"/{receiver,combined}.rs "$out/cow_exercise.rs"
"$r" -vV
"$r" --edition 2024 -D warnings -C panic=abort --crate-type rlib --crate-name cow_exercise -L "dependency=$b" --extern "mrml_storage=$b/libmrml_storage.rlib" --extern "mrml_crypto=$b/libmrml_crypto__core.rlib" "$out/cow_exercise.rs" -o "$out/libcow_exercise.rlib"
e="$out/libcow_exercise.rlib"
"$r" --edition 2024 -D warnings -C panic=abort --crate-type rlib --crate-name cow_report --cfg 'feature="cow-probe-entry"' -L "dependency=$b" --extern "cow_exercise=$e" "$out/report.rs" -o "$out/libcow_report.rlib"
"$r" --edition 2024 -D warnings -C panic=abort -L "dependency=$b" -L "dependency=$out" --extern "cow_exercise=$e" --extern "cow_report=$out/libcow_report.rlib" --extern "mrml_kernel=$b/libmrml_kernel.rlib" "$out/combined.rs" -o "$out/combined"
"$out/combined"
sha256sum "$out/"*
~~~

The exact generated sources matched the passing hosted run. That run
completed the COW assertions before delivering the 12-byte result and the
consecutive terminal marker via the simulated Storage endpoint. The
receiver refused a desktop sender, the wrong endpoint, missing completion
and an overlong record. An independent later receiver control succeeded
with its fixture literal. The retained executable SHA-256 was
`94f9b43a6985f6cd9d29dae4996a8349699b550edf3c891b59ae0466ebe60af9`.
A live same-guest producer admission and checked teardown remain
unverified.

#### Windows hosted replay

Run this PowerShell block from the worktree root in a dedicated PowerShell
process. Set `MRML_ORACLE6_ROOT` to the absolute Oracle 6 r2 Windows bundle
root and `PROVIDER_DIR` to one coherent Windows release archive directory
with its transitive dependencies. The named archive hashes are from the
retained Windows build. Toolchain setup is process-local. The script retains
its fresh output directory beneath `target` for inspection. After saving
any desired receipts, remove only that generated directory.

~~~powershell
$ErrorActionPreference = 'Stop'
$o = (New-Item -ItemType Directory (Join-Path (Resolve-Path ./target).Path ("gigafs-cow-windows-" + [guid]::NewGuid()))).FullName
$src = $o
$examples = 'packages/services/storage/examples'
$lines = [IO.File]::ReadAllLines((Resolve-Path "$examples/gigafs_linux_cow_probe.rs"))
$exercise = ($lines | Where-Object { $_ -cnotmatch '^fn main\(' }) -join "`n"
$receiver = (Get-Content -Raw tools/ci/hosted-storage-result-endpoint.rs) -replace '\r\n', "`n"
$replacement = @"
    let mut sequence = None;
    cow_report::exercise_and_report(|record| {
        sequence = Some(valid.storage_message(&record));
        Ok::<(), core::convert::Infallible>(())
    }).unwrap();
    let record = sequence.expect("COW producer must deliver a result");
"@ -replace '\r\n', "`n"
$enc = [Text.UTF8Encoding]::new($false)
[IO.File]::WriteAllText("$o/cow_exercise.rs", "#![no_std]`n$exercise`n", $enc)
[IO.File]::WriteAllText("$o/combined.rs", $receiver.Replace('    let record = valid.storage_message(&RECORD);', $replacement), $enc)
[IO.File]::WriteAllText("$o/report.rs", ((Get-Content -Raw "$examples/gigafs_pe_cow_result.rs") -replace '\r\n', "`n"), $enc)
if ((Get-FileHash "$o/report.rs").Hash -ne 'D5E8C8A9D59EA5E266A974F09E9A091CA76CC15D52F14251B1A793BE40511AFA') { throw 'Report source changed' }
$b = (Resolve-Path -LiteralPath $env:PROVIDER_DIR).Path
$ErrorActionPreference = 'Stop'
. ./tools/toolchain/setup-oracle.ps1
$r = Join-Path $env:MRML_ORACLE6_ROOT 'bin/rustc.exe'
$link = Join-Path $env:MRML_ORACLE6_ROOT 'llvm-mingw/bin/x86_64-w64-mingw32-clang.exe'
$version = & $r -vV
$version
if ($version -notcontains 'commit-hash: 725c06fe9f32c87125361fadd06faa19be82ee0a') { throw 'Wrong compiler' }
$hashes=@{
libmrml_kernel='F4AE2CC8F0DDF17FE4AD1F798F29DC927BFAFBDB2D55F39FE7A60A29F1CF0FD6'
libmrml_storage='298016DC084440DEE8CDE22A0F4774E5B7A46FC3C0471475C1AF364631DAC823'
libmrml_crypto__core='C0A47263FCDCF824C20668227F7FAECB37D914F9D4646EF08321FCB4AD30C6F2'
libmrml_crypto='4A682ECA64ED594328C64088C62209DB9F7389D3D9876F3D93DBBCF17B342FB3'
}
foreach ($name in $hashes.Keys) {
  $actual=(Get-FileHash "$b/$name.rlib").Hash
  if ($actual -ne $hashes[$name]) { throw "Changed archive $name" }
  "$actual $name"
}
$combined="$src/combined.rs"
$exercise="$src/cow_exercise.rs"
$report="$src/report.rs"
Get-FileHash $combined,$exercise,$report | Format-List Hash,Path
if ((Get-FileHash $combined).Hash -ne '6442e9873df5e9751f405840f7a9cf2891ce11fe4dae375a984088aec518adf2' -or (Get-FileHash $exercise).Hash -ne '309e5518f1da44ed4fd19273da2598803ba07ffd709cf05609f5ec0f6c936d36') { throw 'Source changed' }
$f=@('--edition','2024','-D','warnings','-C','panic=abort','-L',"dependency=$b")
& $r @f --crate-type rlib --crate-name cow_exercise --extern "mrml_storage=$b/libmrml_storage.rlib" --extern "mrml_crypto=$b/libmrml_crypto__core.rlib" $exercise -o "$o/libcow_exercise.rlib"
if ($LASTEXITCODE) { throw 'Exercise compile failed' }
& $r @f --crate-type rlib --crate-name cow_report --cfg 'feature="cow-probe-entry"' --extern "cow_exercise=$o/libcow_exercise.rlib" $report -o "$o/libcow_report.rlib"
if ($LASTEXITCODE) { throw 'Report compile failed' }
& $r @f -L "dependency=$o" -C "linker=$link" -C 'link-arg=-Wl,--stack,67108864' --extern "cow_exercise=$o/libcow_exercise.rlib" --extern "cow_report=$o/libcow_report.rlib" --extern "mrml_kernel=$b/libmrml_kernel.rlib" $combined -o "$o/combined.exe"
if ($LASTEXITCODE) { throw 'Fixture link failed' }
$result=& "$o/combined.exe"
$result
if ($LASTEXITCODE -or $result -cne 'hosted_storage_result=complete desktop=refused wrong_endpoint=refused missing_completion=refused overlong=refused later_run=complete native_teardown=not_checked') { throw 'Unexpected fixture result' }
Get-ChildItem $o -File | Get-FileHash | Format-List Hash,Path
~~~

Windows passed with the same producer and receiver source hashes as Debian.
The retained Windows executable SHA-256 was
`839bf05908f68c1002dbc81227759f9dd335cbb2e1a8b37fb7b81bf6b0a2b3d6`.
The terminal marker and signal revocation are hosted fixture behavior.
Native same-guest admission and confirmed teardown remain unverified.

### Mounted ext4 reservation in the disposable Debian guest

This Gitd prerequisite used one offline QEMU TCG guest and one fresh 8 MiB
regular image with 1 KiB ext4 blocks. It supplements the unmounted image
fixture with evidence from a live Linux file descriptor.

APT downloaded the signed Debian trixie/main amd64 package
`linux-image-6.12.117+deb13-amd64=6.12.117-1` through the existing Debian
trust configuration. The downloaded package matched the authenticated
Packages SHA-256
`ca712d36790184f6ac125ce2b20ea4e2202ae6bb7817b7de268f1f0115ccda73`.
Its extracted kernel matched the retained kernel SHA-256
`14159c607ad9762133db41e479dafecde1d6a5fe715a8d65d292a3262e4b6bed`.
Only package data was extracted. The five modules below came from that
same package and reported release `6.12.117+deb13-amd64`. Virtio PCI and
the virtio core were built into the kernel. Load `virtio_blk`, `mbcache`,
`crc16`, and `jbd2` before `ext4`.

The original initramfs SHA-256 was
`8931fe75c6fefc90009f833afd6bb52d10e6f30d9723664eeee5f4258a7eabc3`.
It supplied BusyBox, `fallocate`, and `df`. The overlay used Debian
`coreutils 9.7-3` for `stat` and `kmod 34.2-2` invoked with argv0
`insmod`. Package verification and an ELF loader dependency check
preceded boot. These are the exact accepted overlay payload hashes.

~~~text
0c7d16c4aea278171792ed78d0dbd8715d8e31f1e03850863e4b744eaaac4101  guest-init
128754b37ab743a539d889a91441c440f9b52df77f4e008b345ff221ce1daeaa  stat
a775c12b9d71d9548654ff98ecc0e5e3378bdaccd52ccb62fa80a5f41e849caf  insmod
b2df024c2ba0a5885e975534a53531a4af5294a1427deb5518ceea2280e8fdd5  ld-linux-x86-64.so.2
95b6c56e628dbd98abd9b4a3c1b1e9784352d9209a05d29eb31e11aeb20178ab  libcrypto.so.3
c66a84daaeb6dc9e981282f22685037ba36914860f749c45dff6ab4273f4ffde  libc.so.6
92e9b4167f9bbc237ca8f5526d82ee99ec9f8dbd0270ef1dd0ab24e2217f48e3  libpcre2-8.so.0
5cb5293b4e7590463b94f7b23152d54807a6a2ccaf8cac9e343908c6692c086c  libselinux.so.1
6c13931760210e8b391b63a337dfe4071346c4ad6e3827694edb7b6989bb16dd  libz.so.1
2b6086dc619ad12d716a5a6a6cec162b7ff9a71bd772b1d07b51751c503afefd  libzstd.so.1
d8340c9dcf0f8d464bca4dd1d058a904130a4e29aa8ebaf01d5cfc194e328b2b  crc16.ko
9631e2f342929a407ee3d561827689822f242427e27717eee82e6747c42b5625  ext4.ko
5074e359b363d243903a3a54df950ee8556f5c7f5790408c2550ab5ad2382f11  jbd2.ko
1ee0fabfb3058995635c6cdc45b459a78bce5930289a763e70cef523351bff1e  mbcache.ko
221b3f4f2c3bd513122527a5b6c3a81462fcbb5a179a07d47cb068b416c819b2  virtio_blk.ko
~~~

For a replay, use a new private directory beneath the caller's worktree
`target`. Refuse an existing directory or image, including a symlink.
Create the regular image exclusively in that directory, verify owner,
type and resolved path, then format only that image with
`truncate -s 8M` and `mke2fs -t ext4 -O ^has_journal -F -b 1024 -m 0 -N 64`.
Package only the verified payload under `ext4-test/` into a gzip-compressed
newc overlay and append it to a scratch copy of the original initramfs.
Supply one raw drive and one virtio-blk PCI frontend. Use Q35, single-thread
TCG, one vCPU, 384 MiB, a 120-second timeout with a five-second kill grace,
and `-no-user-config -nodefaults -display none -monitor none -serial stdio
-nic none -no-reboot`. Boot the verified kernel with
`console=ttyS0,115200n8 quiet loglevel=3 panic=1 rdinit=/bin/sh --
/ext4-test/guest-init`. Retain the console and run `e2fsck -fn` on the
regular image after shutdown.

The accepted guest script follows. It expects only the isolated guest
disk and verifies the payload manifest before loading modules.

~~~sh
set -eu
bb=/bin/busybox
finish() { echo "EXT4_RESULT $1"; exec "$bb" poweroff -f; }
trap 'finish failed' EXIT
"$bb" mount -t proc proc /proc
"$bb" mount -t devtmpfs devtmpfs /dev
test "$(uname -r)" = 6.12.117+deb13-amd64
test "$("$bb" grep -c ':' /proc/net/dev)" -eq 1
cd /ext4-test
"$bb" sha256sum -c payload.sha256
for module in virtio_blk mbcache crc16 jbd2 ext4; do ./ld-linux-x86-64.so.2 --library-path . --argv0 insmod ./insmod "$module.ko"; done
set -- /dev/vd?
test "$#" -eq 1 && test "$1" = /dev/vda && test -b "$1"
"$bb" mkdir /mnt/ext4
"$bb" mount -t ext4 -o nodev,nosuid,noexec /dev/vda /mnt/ext4
stats() { /ext4-test/ld-linux-x86-64.so.2 --library-path /ext4-test /ext4-test/stat "$@"; }
counts() { stats -f -c '%f %d' /mnt/ext4; }
cd /mnt/ext4
set -- $(counts)
blocks=$1 inodes=$2
echo "baseline $(counts)"
set -C
exec 3>held
set +C
id=$(stats -Lc '%i' /proc/self/fd/3)
test "$(stats -Lc '%s %b' /proc/self/fd/3)" = '0 0'
echo "created inode=$id $(counts)"
/usr/bin/fallocate --keep-size --length 4096 /proc/self/fd/3
test "$(stats -Lc '%i %s %b' /proc/self/fd/3)" = "$id 0 8"
# The fixture uses 1 KiB filesystem blocks.
test "$(counts)" = "$((blocks-4)) $((inodes-1))"
echo "held inode=$id size=0 sectors=8 $(counts)"
exec 3>&-
exec 3<held
test "$(stats -Lc '%i %s %b' /proc/self/fd/3)" = "$id 0 8"
test "$(counts)" = "$((blocks-4)) $((inodes-1))"
echo "reopened inode=$id size=0 sectors=8 $(counts)"
exec 3<&-
"$bb" rm held
test ! -e held
test "$(counts)" = "$blocks $inodes"
echo "reclaimed $(counts)"
cd /
"$bb" umount /mnt/ext4
finish pass
~~~

| Stage | Free 1 KiB blocks | Free inodes | File observation |
| --- | ---: | ---: | --- |
| Baseline | 8,094 | 53 | Fresh filesystem |
| Exclusive creation | 8,094 | 52 | Inode 12, length 0, zero 512-byte sectors |
| Held descriptor | 8,090 | 52 | Inode 12, length 0, eight 512-byte sectors |
| Close and reopen | 8,090 | 52 | Inode 12, length 0, eight 512-byte sectors |
| Unlinked after close | 8,094 | 53 | Path absent |

The guest printed `EXT4_RESULT pass` and powered down. Read-only
`e2fsck` completed all five passes. The cleaned image SHA-256 was
`4d57186f7d6164c7a9aea74e5ee35ba8067ef3c87b9a3adb1263f398cbcf6a5a`.
The retained preflight and combined console/e2fsck receipts have SHA-256
`c6786400bfd4c59f7e672e478532681b57f2a83b2ea0b4f4d5ff094f4131e211` and
`dc2be561ff46cfd8cd4c4f0faca8f710dad5cf01d6c903cfe1b50130e0537906`.

For Gitd, the next distinct isolated check is to write a known small
payload through the reserved descriptor and verify exact readback and
block accounting while an independently bounded allocation competes for
remaining space. The current receipt establishes pre-write allocation,
ordinary reopen and exact reclamation. Power-loss behavior, durable
settlement and Storage-owner authorization remain unverified.

#### Bounded competing allocation

A separate run on a fresh 8 MiB image retained the original descriptor
throughout. Inode 12 reserved 4 KiB at length zero. Inode 13 then
reserved 64 KiB at length zero and succeeded. Free counts moved from
8,094 blocks and 53 inodes at baseline to 8,090 and 52 after the first
reservation, then 8,026 and 51 after the rival reservation. Blocks were
1 KiB.

A helper inherited descriptor 3, wrote exactly 4,096 bytes with
`pwrite`, synced with `fsync`, and read all 4,096 bytes back with
`pread`. Each byte matched the synthetic pattern `offset % 251`.
Inode 12 reached length 4,096 with its original eight 512-byte sectors.
Free counts stayed at 8,026 and 51 through the write and returned to
8,094 and 53 after both files were removed. The guest powered down
normally, and read-only `e2fsck` passed. The run receipt SHA-256 is
`c0cc9a05cb8715f735ef94f9041fa773ac2f37127376ca28345bdcae9c289c63`.

#### ENOSPC with a held reservation

A fresh 8 MiB guest image used the same 1 KiB ext4 block size. The
rival reserved 7,919 KiB from the measured 7,927 KiB available after
the original 4 KiB hold. A separate 65,536-byte request returned
`ENOSPC` (errno 28) after partially allocating 8 KiB. The held
descriptor then wrote, synced, and read back exactly 4,096 bytes
(pattern `offset % 251`). Its inode still occupied eight 512-byte
sectors and the write did not change free or available blocks.

| Stage | Free 1 KiB blocks | Available 1 KiB blocks | Free inodes |
| --- | ---: | ---: | ---: |
| Baseline | 8,094 | 7,931 | 53 |
| Original reservation | 8,090 | 7,927 | 52 |
| Rival reservation | 171 | 8 | 51 |
| Failed request and original write | 163 | 0 | 50 |
| Cleanup | 8,094 | 7,931 | 53 |

The guest closed the three descriptors, removed the three fixture
files, unmounted, and powered down normally. Read-only `e2fsck`
passed. The accepted receipt SHA-256 is
`74fe1393fede425bca28efdcd15192244a934db7a6693b54bf535e3090a68729`.
The cleaned image SHA-256 is
`12cfd3e923181897bd11c407804d585a4bacc1a4f6c87d8721beaf78b1d2d11e`.
Power-loss behavior, durable settlement, and Storage-owner authority
remain unverified.

#### Clean shutdown and fresh-boot readback

This separate run used a fresh 8 MiB ext4 image with 1 KiB blocks.
Each guest verified the single `/dev/vda` device, its
`mrml-ext4-reboot` serial, 16,384 sectors, kernel release and overlay
hashes. The first guest exclusively created inode 12 and reserved
8,192 bytes with length zero and sixteen allocated 512-byte sectors.
It wrote and synced 4,096 bytes with byte `i` equal to `i % 251` for
offsets 0 through 4,095, compared all bytes, and unmounted cleanly.

| Stage | File length | Allocated sectors | Free 1 KiB blocks | Available 1 KiB blocks | Free inodes |
| --- | ---: | ---: | ---: | ---: | ---: |
| Baseline | Absent | 0 | 8,094 | 7,931 | 53 |
| Synced before first shutdown | 4,096 | 16 | 8,086 | 7,923 | 52 |
| After fresh boot | 4,096 | 16 | 8,086 | 7,923 | 52 |
| After unlink | Absent | 0 | 8,094 | 7,931 | 53 |

The runner verified the first unmounted image hash before the second
boot. The second guest reopened inode 12 read-only, compared all 4,096
bytes with the same pattern, closed and unlinked the file, and
unmounted. Both guests powered down, and read-only `e2fsck` passed
after each stop. The aborted setup run measured the initramfs instead
of the ext4 mount and stopped at the baseline guard before writing.
The accepted runner entered the verified mount before measuring.

| Retained artifact | SHA-256 |
| --- | --- |
| Image between boots | `638c2eebf1b6eb5fc3c615350087decef1c071128fb438bc7525cf853fc141a9` |
| Image after cleanup | `c55bd445bc149d813054d414e3671e917daf8e388a6c4949411c15a964736f11` |
| Two-phase runner source | `cdc19e6e665bd7bf7eea789b182a02ffa362e49c4f875a24ab9c98934606b238` |
| Guest script source | `a1f044bdc3de571fa808ae4d6d7302dc54d91331be2fa09fd1586699551cb213` |
| Combined console and filesystem receipt | `1ea31f5989482edc6c5d688d20696a89229a3d01dd82357b7ce5e17fd80b806e` |

For Gitd, the first unverified owner operation is the proposed
`BeginAttemptV1` before the publisher creates its lock or writes
candidate files. The owner needs to bind exclusive file creation and
allocation to the exact admitted export, reserve both blocks and
inode slots, record the attempt, and return a staging handle confined
to that hold. Runtime's `File::create_new_read_write` and
`File::allocate_prefix` are descriptor operations available to a
future owner. The guest used Linux `fallocate --keep-size` and exercised
neither the Runtime wrapper nor that owner operation.
[Gitd owner boundary](../gitd/operations/STORAGE_OWNER_PILOT.md)
· [Runtime file operations](../../packages/libraries/runtime/src/file.rs)

This establishes ordinary persistence across clean shutdown on the
disposable filesystem. It grants no live staging or release authority.
Power-loss recovery and authenticated owner settlement remain unverified.

#### Owner admission before mirror staging

There is no existing Storage method that validates an enrolled hosted
Gitd export and its exact current owner and selection. The nearest
checks operate in different domains.

- The session-backed volume `open` and `borrow_file` check a block
  session and an admitted file within its recovered volume. The
  hosted immutable generation owner pins that backing for reads.
  Neither type binds a hosted export root to a Gitd selection.
  [Session volume](../../packages/services/storage/src/session_volume_open.rs)
  · [Generation owner](../../packages/services/storage/src/block_service/hosted_immutable_generation.rs)
- Gitd's `publish` checks the canonical directory and calls
  `active_generation` after opening and locking `publisher.lock`.
  That check occurs after the first potential export write and lacks
  an enrolled owner binding. Admission belongs before this call path.
  [Mirror publisher](../../packages/services/gitd/src/mirror_ingest.rs)
- `ScratchExtents::create_allocated` reserves known file prefixes
  within its own scratch pool. The future export owner would have to
  retain equivalent file custody or an enforced filesystem budget for
  both resources across all staging writes, including directory and
  lock metadata. Neither that scratch pool nor free-space observation
  enforces this export's full budget.
  [Scratch allocator](../../packages/tools/git/src/scratch_extents.rs)
- `AuthenticatedRecoveryJournal::compare_and_store` selects a fixed
  authority recovery record through a serialized monotonic counter.
  Its `RecoveryJournalBackend` requires already provisioned,
  authenticated durable slots. An export-attempt record has a different
  binding and requires a real backend with equivalent custody and
  uncertainty semantics.
  [Recovery journal](../../packages/services/storage/src/recovery_journal.rs)

The first testable owner change is a pre-staging operation on a real
enrolled export. Under the owner's serialization boundary, authenticate
the caller, resolve the enrolled backing, compare the exact current
generation and statement digest (or owner-attested genesis), and record
a provisional attempt with no staging handle. Exercise one accepted
binding and refusals for wrong peer, stale selection, and unavailable
durable state. Assert that neither the publisher lock nor any candidate
file exists after each case. Recovering the provisional state must
preserve the absence of staging authority. Only a later transition
with a verified block-and-inode hold on the same backing may return
a staging handle. An unresolved transition retains custody for
reconciliation.
[Proposed owner protocol](../gitd/operations/STORAGE_OWNER_PILOT.md)

##### Private provisional record draft

The existing Gitd test types provide a vocabulary for the fields.
`DirectoryIdentity` is a device/inode/UID observation.
`PublicationBinding` adds a declared owner UID, expected generation,
proposed generation and proposed statement SHA-256. Its expected prior
generation lacks the prior digest. `SelectedStatement` supplies that
generation and digest pair, and `DeclaredSelection` carries it as
caller data. Storage's `VolumeId` and `BlockDeviceId` identify objects
in the block stack. The hosted export enrollment still needs its own
stable backing binding and owner-scoped attempt identity.
[Gitd declaration types](../../packages/services/gitd/tests/mirror_intake_resources.rs)
· [Storage volume identity](../../packages/services/storage/src/identity.rs)
· [Block identities](../../packages/services/storage/src/block_service.rs)

Proposed fixed-size logical fields for one owner-private provisional row:

| Field | Draft representation |
| --- | --- |
| Enrollment | Opaque export ID and enrollment revision, plus the owner-resolved backing identity. A saved device/inode/UID tuple is supplementary evidence against the owner's reopened backing. |
| Caller and attempt | Owner-enrolled peer ID, caller-scoped idempotency ID, and owner-assigned attempt ID. Keep each ID as a distinct opaque fixed-width type once the real owner defines its namespace. |
| Prior selection | Explicit owner-attested empty state or a nonzero `u64` generation and exact `[u8; 32]` statement SHA-256. Backend unavailability is a refusal outside this field. |
| Proposed selection | Nonzero `u64` generation and independently verified exact `[u8; 32]` statement SHA-256. |
| Requested demand | Two `u64` values for bytes and inodes. These record the request only. |
| State | Provisional and owner record revision. No descriptor, staging handle, capacity grant, or release marker. |

Under one owner lock, resolve the live peer, enrollment revision and
backing, compare the durable prior selection including its digest, and
require the proposed generation to advance. A retry of the same
peer-scoped idempotency ID must match the full request and recorded
attempt binding. At later publication, repeat the exact peer/backing
and prior-selection comparisons against the expected owner revision,
then match the sealed candidate generation and statement digest to
that attempt. Mismatch or unavailable durable state leaves staging
and selection unchanged.

This is a logical record, with no encoding or accepting constructor
specified. The first independently testable comparison is equal
generation with unequal prior digest. It must refuse before the
provisional record is written. The real owner's enrolled identity
types and durable compare-and-store boundary are prerequisites for
that test to prove admission.

##### Restart comparison and publication boundary

`AuthenticatedRecoveryJournal::compare_and_store` compares the
selected fixed-size authority state, writes and verifies the inactive
slot, advances the expected counter, and reloads the selected state.
`load_current` derives the slot from the authenticated counter and
checks that exact slot. It has no search for a fallback generation.
The tests `uncommitted_inactive_slot_is_ignored_after_increment_failure`
and `corrupt_current_slot_never_selects_valid_prior_generation`
already cover those recovery rules for authority state.
[Storage recovery journal](../../packages/services/storage/src/recovery_journal.rs)

The concrete `open_recovery_journal` path verifies the layout and
policy before obtaining a TPM-backed counter and two fixed NV slots.
Those slots belong to authority recovery. The journal's Rust
`&mut self` serializes calls on one instance, while the backend
contract requires a serialized expected-counter advance. A Gitd
owner needs separate export-scoped serialization spanning enrollment
validation, prior-selection comparison, record publication and restart
recovery. Neither the authority slots nor Gitd's later
`publisher.lock` supplies that scope.
[TPM journal admission](../../packages/libraries/uefi/src/tpm.rs)
· [Gitd publisher](../../packages/services/gitd/src/mirror_ingest.rs)

Once the real owner and its separately provisioned record store
exist, use one private export, one selected generation and two
distinct prior digests. Run these bounded offline checks through the
owner's actual compare-and-store boundary:

1. With durable selection `(g, A)`, present expected selection
   `(g, B)` where `B != A`, keeping owner, backing and peer fixed.
   Require a conflict before writing the inactive record or advancing
   its publication marker. Reload under a new owner instance and
   compare the exact selected record and revision with the baseline.
2. With expected selection `(g, A)`, inject a single stop immediately
   after the inactive provisional record is verified and before the
   publication marker advances. Reopen the same disposable backing
   using a new owner instance. Verify that the old marker still
   selects the old state and that the provisional bytes confer no
   visible attempt. Retry the same request once and require at most
   one published provisional row if compare-and-store succeeds.
   An unreadable or ambiguous marker must return unavailable and
   block retry until reconciled.

Both checks observe record and revision only. The publisher remains
uninvoked, so no publisher lock, candidate, capacity grant, or staging
handle is created. An injected stop checks selection across reopen.
A power-loss test and live export authority are separate prerequisites.
