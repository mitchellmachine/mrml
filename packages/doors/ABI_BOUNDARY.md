# Doors personality boundaries

The host target and guest ABI are separate choices. A Windows fixture built
on a Linux host still exercises the Windows personality. The kernel and VMM
own application admission, installed entry and stack mappings, projected
resources, and retirement. [Architecture](../../docs/WINE_MICROVM.md#architecture) · [Factory](../system/kernel/src/application_microvm.rs#L11)

| Contract | Owner |
| --- | --- |
| Bounded bytes and layout | [Doors Common](common/mrml.toml) is a dependency-free, opt-in library. Its [layout](common/src/launch_layout.rs) describes ranges and an entry address. Its [append helper](common/src/console_bytes.rs) returns the new occupied prefix length inside an already lent buffer. A consumer can borrow that prefix as a byte slice. Format admission, output grants, and eventual publication remain with their owners. |
| Windows startup and exit | [Windows Core](core/src/lib.rs) re-exports the Common modules and owns Win32 handles, accepted UTF-16 parameters, and the full unsigned Windows exit value. The existing offline fixture selects stdout using STD_OUTPUT_HANDLE and checks a separate buffer grant. A caller preparing a fixture can limit that borrow to the smaller of the logical stdout budget and the available owner-lent storage. An absent budget or grant leaves stdout unavailable in this model. A granted zero-length window permits selection with zero byte capacity. An accepted command line carries no right to open a path or device. [Command-line intake](core/src/command_line.rs#L57) · [Hosted replay](core/fixtures/replay_x64_calls.rs#L176) |
| Linux termination | [Doors Linux](linux/src/lib.rs) owns wait-facing termination values for x86-64. Normal completion carries an eight-bit exit value. Signal termination carries a distinct signal number. The ordinary child wait decoder also distinguishes a stop and a continuation without converting them into terminal results. Linux consumers can opt into Common separately for layout and bytes. ELF validation, entry conventions and syscall decoding remain planned. [Linux wait semantics](https://man7.org/linux/man-pages/man2/wait.2.html) |

## Windows NT synchronization state

[Windows Core](core/src/nt_sync.rs) implements allocation-free event and
semaphore state for a Windows personality owner. The state operations
take an exclusive Rust borrow. They operate on one object and never
register, block, or wake a task.

A manual event remains signaled across acquisitions until reset. An
automatic event clears its signal after one successful acquisition.
Setting an already signaled event leaves one signal. Set and reset
return the previous signal. A semaphore holds a 32-bit count, a positive
maximum, and releases a positive number of permits. Each successful
acquisition consumes one permit. A release returns the previous count.
Creation above the maximum and a release above the maximum are refused.
An unsuccessful release preserves the count, including when addition
would overflow. [Linux ntsync behavior](https://docs.kernel.org/userspace-api/ntsync.html)

Doors' current console handles are fixture-local. The live application
route identifies a launch and its projected resources. Neither gives a
Windows application an admitted synchronization handle. The Gigakernel
scheduler can block or wake a task, and `TaskRuntime` already retains
exact task and wait generations for blocked IPC receives. That receive
path owns its own registration and cancellation.
[Doors handles](core/src/lib.rs) ·
[Application owner](../system/kernel/src/application_microvm.rs) ·
[Scheduler transitions](../system/kernel/src/scheduler.rs#L649) ·
[Blocked receive ownership](../system/kernel/src/task_runtime.rs#L3007)

Native integration needs these steps in order.

1. Admit typed synchronization objects with bounded storage and distinct
   wait and modification rights. Resolve every handle under the exclusive
   application owner borrow before observing or changing object state.
   Derive mutex ownership from the runtime's current live task.
   Add recursive acquisition, final release, and an explicit abandoned
   acquisition result.
2. Resolve and validate every object in a bounded wait set before changing
   any object. Wait-any returns one selected entry. Wait-all commits all
   successful acquisitions under one owner transaction. Cover repeated
   handles and equivalent references before either operation can consume
   permits or automatic signals.
3. Give each pending wait an owner-issued registration bound to the
   runtime and task generation. Coordinate registration and signaling with
   the scheduler so a wake cannot be lost. Resolve success, timeout, or
   cancellation exactly once and detach the registration from every
   object. Use the runtime's clock and cancellation ownership.
4. On task retirement, withdraw pending waits and mark held mutexes
   abandoned before reusing the task identity. Revoke synchronization
   handles and release their objects under the application owner. Verify
   scheduler and retirement behavior separately from hosted state tests.

Hosted unit tests exercise the single-object state transitions.

### Atomic NT wait-set contract

Use the Windows NT personality's object waits as the target. Microsoft
documents the Win32 `WaitForMultipleObjects` entry point's caller-order
selection, wait rights, no repeated handle, and no acquisition until a
wait-all set is ready. Linux ntsync documents acquisition of one ready
object for wait-any and an atomic batch for wait-all. Its wait-any
permits repeated object identities and specifies the lowest matching
index for that repeated object. Its wait-all refuses repeated identities.
[Windows object waits](https://learn.microsoft.com/en-us/windows/win32/api/synchapi/nf-synchapi-waitformultipleobjects) ·
[Linux ntsync waits](https://docs.kernel.org/userspace-api/ntsync.html)

For the first Doors slice, reject an empty or oversized request and
resolve every entry with wait rights in the current application and
object lifetime before inspecting readiness. Reject duplicate resolved
identities in both modes, including two distinct handles to the same
object. This is a conservative Doors decision for aliases. The
published Windows entry-point contract expressly rules out repeated
handles. Never merge duplicate entries or acquire an earlier ready
entry while a later entry still awaits validation.

- **Wait-any** scans the supplied order and selects the lowest ready
  request index. Only the selected object advances. A consumed
  automatic event clears, a semaphore loses one permit, and a manual
  event stays signaled. Return the selected request index.
- **Wait-all** checks simultaneous readiness, prepares each acquisition,
  and commits all changes inside the same exclusive owner transaction.
  An unavailable entry or a refused preparation leaves every member
  untouched. For example, a recursion limit discovered during
  preparation cannot consume an earlier automatic event. Two public
  single-object operations with intervening unlocks cannot implement
  the batch. [Single-object transitions](core/src/nt_sync.rs)
- **Abandonment** qualifies a successful acquisition. It grants the
  mutex at depth one and clears the marker only when that acquisition
  commits. Wait-any reports abandonment only for its selected object.
  A lower-index ordinary ready object wins over a later abandoned one.
  Wait-all commits its whole ready set and carries an abandoned result
  if any acquired mutex was abandoned. Keep the first abandoned index
  by request order for local diagnostics. Windows documents the
  abandoned return range for a successful wait-all. Linux ntsync can
  return `EOWNERDEAD` after acquisition and does not identify which
  mutexes in a wait-all batch were abandoned.
  [Windows return values](https://learn.microsoft.com/en-us/windows/win32/api/synchapi/nf-synchapi-waitformultipleobjects#return-value) ·
  [Linux abandonment](https://docs.kernel.org/userspace-api/ntsync.html)

For future queued waits, the Windows-facing adapter converts the
relative interval once through the clock owner. A zero interval
attempts the validated acquisition immediately and reports timeout if
it would block. Linux supports absolute monotonic or realtime
deadlines. Its additional alert event is separate from cancellation
and takes lower priority than ready primary objects.
[Windows timeout behavior](https://learn.microsoft.com/en-us/windows/win32/api/synchapi/nf-synchapi-waitformultipleobjects#parameters) ·
[Linux deadline and alert](https://docs.kernel.org/userspace-api/ntsync.html)

For the Doors queue design, one owner serializes acquisition, expiry
and cancellation against the exact wait registration. A terminal
result already committed wins. For a pending finite wait, an owner
observation at or after the deadline commits expiry before trying
acquisition or cancellation. Before the deadline, whichever action
first commits against the still-pending registration wins. A separate
signal can leave its object ready after the wait expires or is
cancelled. Remove the registration from every object exactly once and
discard stale completions. This tie rule is a Doors design decision.
The runtime's blocked IPC receipt provides an existing example of
exact-generation cancellation and expiry, with its own receive
authority. [IPC wait ownership](../system/kernel/src/task_runtime.rs#L2911)

The first [immediate fixture](core/fixtures/nt_sync_wait_set.rs)
uses published event and semaphore values, a private table, and a
four-entry bound. It covers ordered selection, a failed wait-all and
retry, duplicate identities, invalid trailing identities, and invalid
set sizes. It has no live handle resolver or queued waits.

The Doors Core test module also exercises one immediate transaction on a
bounded, ordered slice of disjoint mutable event and semaphore borrows.
It reuses the single-object transitions under the same exclusive borrow
for readiness and commit. Wait-any returns a request position. Wait-all
leaves every member intact until the entire set is ready.
[Private Core checks](core/src/nt_sync.rs)

The guest-local [ApplicationTask caller check](../system/bootloader/src/application_task.rs#L49)
binds the scheduler's current task to the active address-space root. That
probe uses `TaskRuntime<1, 0>` and has no admitted synchronization
objects. The host-side
[launch endpoint](../system/kernel/src/application_microvm.rs#L72)
identifies a launch. The task-local
[capability lookup](../system/kernel/src/capability.rs#L163) checks a grant's
slot generation and rights and returns an `ObjectId` value. The
application's synchronization registry still needs a binding from that
authorized identifier to its own live object slot and incarnation.

The missing immediate-wait operation belongs to the guest application
owner. Within one exclusive scope over its runtime grants and object
registry, it authenticates the caller, validates the complete handle list
and wait rights, checks each live incarnation, and rejects aliases before
lending disjoint mutable object borrows through readiness and commit.
Object mutation, revocation, final retirement and slot reuse must use
that same owner scope. Slot reuse advances the incarnation without
wrapping. A refused request leaves object state and registration capacity
unchanged. Only the result leaves the immediate transaction. Pending
registrations require their own owner-issued lifetime. The borrowed
transaction remains private to the Core test harness.
[Runtime revocation](../system/kernel/src/task_runtime.rs#L1327) ·
[Task retirement](../system/kernel/src/task_runtime.rs#L1868) ·
[Inert incarnation refusal](core/fixtures/nt_sync_wait_lifetime.rs#L204)

| Further deterministic case | Required result |
| --- | --- |
| An earlier ordinary event and a later abandoned mutex are ready | Wait-any consumes the event and leaves the abandoned mutex unchanged. An abandoned mutex placed first acquires at depth one and reports abandonment. |
| A ready event, an abandoned mutex and a later unavailable or refused acquisition | Wait-all preserves all three, including the abandoned marker. After the obstruction clears, all acquire together and the result carries abandonment. |
| Commit at tick 9, then timeout at deadline 10 or cancellation | The first acquisition persists. Each later action leaves the recorded result and peer registrations untouched. |
| Signal and cancellation reach a pending registration at deadline 10 | Expiry wins, the signal stays available, and no acquisition is reported. |
| Cancellation commits at tick 9, then signal and expiry arrive | Cancellation remains the only result. The signal stays available and a stale registration cannot consume it. |

## Linux timespec values

[Doors Linux](linux/src/time.rs) accepts supplied x86-64 Linux timespec
fields as signed 64-bit seconds and fractional nanoseconds. The fractional
field must be within `0..=999_999_999`. A normalized value can retain
negative seconds. `as_duration` accepts only nonnegative values and uses
`core::time::Duration` to preserve seconds and fractional nanoseconds
without normalization or rounding. [Linux v6.12 time types](https://github.com/torvalds/linux/blob/v6.12/include/uapi/linux/time_types.h) ┬╖ [Linux timespec fields](https://man7.org/linux/man-pages/man3/timespec.3type.html)

`from_duration` accepts whole seconds through `i64::MAX`. Every duration
in that range round-trips through `Timespec` without changing its fraction.
The x86-64 little-endian value format occupies 16 bytes. Seconds are the
first signed eight-byte field and normalized fractional nanoseconds are the
second. Byte round trips preserve the full signed seconds range, including
values outside the nonnegative duration conversion.

This is a Rust value contract. A future time-service owner must select the
clock domain, authorize each operation and supply the actual observation.
Conversion gives no clock reading, timer, or syscall authority.

### Linux timeval values

`Timeval` accepts supplied signed seconds and microseconds. It carries whole
seconds into the signed seconds field, checks that addition, and keeps the
fraction in `0..=999_999`. A `Timeval` converts exactly to `Timespec`.
The inverse requires the nanosecond fraction to be divisible by 1,000.
A sub-microsecond remainder causes refusal.

The x86-64 little-endian value has two signed eight-byte fields, seconds
followed by normalized microseconds. The decoder requires a normalized
fraction. This contract supplies arithmetic and value bytes. A future
time owner still selects the timestamp source and clock domain and owns
any timer service or syscall operation. [Linux v6.12 time types](https://github.com/torvalds/linux/blob/v6.12/include/uapi/linux/time_types.h) · [Linux timeval fields](https://man7.org/linux/man-pages/man3/timeval.3type.html)

## Linux startup argument tables

[Doors Linux](linux/src/startup.rs) describes the argument and environment
prefix inside a slice the caller already owns. Supply a byte offset from a
logically 16-byte-aligned origin and the two entry counts. The first
eight-byte word is the argument count. Each following table is a contiguous
range of eight-byte slots. Its exclusive end names the null word that
terminates that table. Both null words occupy space even for empty tables.
The helper uses only the slice length and bounds both counts before
calculating byte offsets.

The AMD64 entry alignment applies to the count word. The prefix ends
immediately after the environment null word, with no padding before the
future auxiliary vector. The helper reserves no bytes for auxiliary entries,
their `AT_NULL` terminator, or the argument and environment strings. An
empty table is a value-level test case. Linux v6.12 normalizes an empty
argument list on the ordinary exec path. [AMD64 psABI, Process Initialization](https://gitlab.com/x86-psABIs/x86-64-ABI/-/blob/e1ce098331da5dbd66e1ffc74162380bcc213236/x86-64-ABI/low-level-sys-info.tex) · [Linux v6.12 ELF table ordering](https://github.com/torvalds/linux/blob/v6.12/fs/binfmt_elf.c) · [Linux v6.12 exec argument normalization](https://github.com/torvalds/linux/blob/v6.12/fs/exec.c)

The future installed owner must validate actual entry alignment, admission
and backing separately. This contract returns only offsets. ELF loading,
slot values, stack placement, syscall execution, and runtime qualification
remain outside this checkpoint.

## Own the hosted Linux startup values

[HostedStartupRequest](linux/src/startup.rs) copies the ordered arguments,
environment entries and absolute current-directory path supplied for one
hosted session. It preserves raw Linux bytes, including non-UTF-8 bytes,
empty arguments and values, and repeated environment names. Each environment
entry has a nonempty name before its first '='. The fields exclude NUL.
This fixture profile admits up to 32 combined argument and environment
entries and 4,096 combined bytes including the path. Its empty argument
list remains empty. These are hosted fixture limits.

The request supplies its stored counts to the existing argument-table
planner without writing slots or strings. The directory is stored as
supplied, without lookup or normalization. The fixture uses no host
startup state and creates no installed process or filesystem authority.

## Linux auxiliary-vector subset

The [scalar auxiliary-vector description](linux/src/auxiliary.rs) accepts up
to five typed entries, including one explicit `AT_NULL` at the end.
`AT_PAGESZ` models a 4096-byte page size and `AT_CLKTCK` a positive clock-tick
frequency. Each may appear once, in either order.
Both are synthetic profile values supplied by the caller. The description
retains order and reports sixteen bytes per entry, including the terminator.
A vector with only `AT_NULL` can describe the empty scalar subset.
[AMD64 psABI, Auxiliary Vector](https://gitlab.com/x86-psABIs/x86-64-ABI/-/blob/e1ce098331da5dbd66e1ffc74162380bcc213236/x86-64-ABI/low-level-sys-info.tex) · [Linux v6.12 auxvec definitions](https://github.com/torvalds/linux/blob/v6.12/include/uapi/linux/auxvec.h)

The optional program-header pair carries `AT_PHENT` and `AT_PHNUM` together.
The caller supplies the width and count from already validated, immutable
loader metadata. This subset checks a 56-byte ELF64 entry width and a
positive ordinary count below `PN_XNUM`. It does not resolve extended
numbering. Both fields are scalar descriptions. The loader retains the
table's identity, byte coverage and address. The scalar checks do not
validate `AT_PHDR`, `AT_ENTRY`, backing, capabilities, identities, or
process privileges. [Linux v6.12 ELF definitions](https://github.com/torvalds/linux/blob/v6.12/include/uapi/linux/elf.h)

A future launcher must establish the actual ABI profile and validate a
complete auxiliary vector, including any address-bearing entries it needs.
It must place the vector immediately after the environment null word in
authorized backing. This interface checks a borrowed sequence and its span.
It has no address-valued entries and makes no backing or startup claims.

## Compile-only checks

Use the pinned Oracle compiler for non-elevated Windows and non-root Debian.
Build library metadata with Rust edition 2024, --crate-type lib,
--emit=metadata, -D warnings, -C panic=abort, and -C opt-level=3. Use a fresh
output directory for each host and set the relevant --extern paths explicitly.
The standard compiler sysroot supplies core.

| Check | Inputs and expected compile-time observation |
| --- | --- |
| Common-only consumer | Compile Common's src/lib.rs with no project externs. Compile a small no_std consumer with only mrml_doors_common as an external crate. Construct or receive an ApplicationLaunchLayout and use console_bytes::append on caller-supplied storage. The consumer can borrow just the resulting prefix. |
| Linux descriptor number | Compile [the fixture](linux/fixtures/descriptor_number.rs) against Doors Linux metadata. It checks the four-byte size and alignment, the stdout number and exact scalar round trips. |
| Linux write result | Compile [the fixture](linux/fixtures/write_byte_count.rs) against Doors Linux metadata. It checks the eight-byte size and alignment and exact count round trips. |
| Linux terminal values | Compile linux/src/lib.rs as mrml_doors_linux with no project externs. Compile [the fixture](linux/fixtures/termination.rs) with --extern mrml_doors_linux pointing to that metadata. Its compile-time assertions keep a normal exit of 143 distinct from termination by signal 15 and check the signal-number bounds. Additional assertions decode ordinary exit, signal, stop, and continuation words. |
| Windows startup and bounded stdout | Compile Windows Core with Common and build a consumer using those two metadata files. Accept an existing ConsoleCommandLine and ApplicationLaunchLayout alongside a separate optional plan budget and lent buffer. Check both capacity limits, absent grants, zero capacity, and the documented stdout selector. A Windows exit value retains every bit independently of the Linux model. |
| Linux timespec values | Compile [the fixture](linux/fixtures/timespec.rs) against Doors Linux metadata. It checks zero, a positive fractional duration, and the normalized signed value boundary. |
| Linux timespec bytes | Compile [the fixture](linux/fixtures/timespec_bytes.rs) against Doors Linux metadata. It checks a positive fractional value and the largest representable duration through both conversions. |
| Linux timeval values | Compile [the fixture](linux/fixtures/timeval.rs) against Doors Linux metadata. It checks normalized microseconds, exact timespec conversion, and the little-endian value at representable boundaries. |
| Linux startup argument tables | Compile linux/src/lib.rs with no project externs, then compile [the fixture](linux/fixtures/startup_arguments.rs) against that metadata. It checks table bounds, empty and one-argument shapes, and an aligned multiword prefix. |
| Linux auxiliary vector | Compile linux/src/lib.rs with no project externs, then compile [the fixture](linux/fixtures/auxiliary_vector.rs) against that metadata. It checks explicit termination, entry ordering, the optional program-header pair, and composition with the argument layout. |
| Composed Linux startup layout | Compile [the fixture](linux/fixtures/startup_layout.rs) against Doors Linux metadata. Both layouts check continuity between the argument and auxiliary blocks, including an interior aligned start. |
| Borrowed Linux startup blocks | Compile [the fixture](linux/fixtures/startup_view.rs) against Doors Linux metadata. Two consumers compare ranges and bytes for populated tables and an empty environment. |

These checks type-check data and policy boundaries without starting a guest or
loading an application. Existing Windows callers can continue to use Core's
re-exported Common paths. The public result for each personality retains its
own termination type.

## Linux child wait status

Use the Doors Linux decoder for an ordinary x86-64 Linux child status word.
The [Linux wait API](https://man7.org/linux/man-pages/man2/wait.2.html)
distinguishes normal exit, termination by signal, stop, and continuation.
[Linux v6.12's wait producer](https://github.com/torvalds/linux/blob/v6.12/kernel/exit.c)
and the [glibc 2.40 status definitions](https://github.com/bminor/glibc/blob/glibc-2.40/bits/waitstatus.h)
show the corresponding packed fields. The ordinary stop form uses low
byte `0x7f` and the stop signal in the high byte. The complete value `0xffff`
means continuation. For signal termination, the decoder uses the signal
number and discards the documentary core-dump bit. Extended tracing
encodings are outside this contract.

A future process lifecycle producer must first establish that its wait
actually reported the exact child and that the status belongs to that
observation. A wait return code, a no-event poll, and a `waitid` result are
different inputs. Decode a status only after the child was reported.
Handle stopped and continued observations without completing the process.
Only the terminal variant supplies a normalized `LinuxTermination`. Terminal
classification supplies neither authenticated delivery nor retirement evidence.

## Composing a Linux startup description

A future launcher must first bind the selected ABI profile, the admitted
image generation, and owner-supplied startup data to one launch. Treat the
argument table and auxiliary vector as descriptions of that data. The
launcher retains responsibility for the actual entry alignment and the
bounds of its owned stack window.

1. Validate the argument and environment strings and their counts under the
   selected profile. Describe the count and both null-terminated tables with
   `StartupArgumentTable::in_slice`. Its `prefix().end` is the first byte
   after the environment null word. The 16-byte entry alignment applies to
   the count word. Keep the following vector adjacent without rounding this
   end offset up to another 16-byte boundary.
2. For the scalar subset, validate the supplied entries with
   `AuxiliaryVector::new`. Its `byte_len()` includes the final `AT_NULL`.
   Check the sum of the prefix end and that span for overflow and against
   the same logical extent. A complete startup vector needs its own
   validated entries and extent, including any entries supplied by the
   admitted image or loader. The scalar subset grants no backing rights.
3. Keep process-result delivery separate. A future lifecycle producer must
   associate each wait observation with the exact admitted child and launch.
   Stopped or continued observations leave it active. Result publication
   requires authenticated terminal delivery and owner-confirmed retirement
   of that launch's projection and backing.

This composition describes relative ranges and ownership prerequisites. It
does not perform stack placement or establish guest startup, live wait
delivery, or teardown evidence.

### Checked startup metadata extent

`StartupMetadataLayout::in_slice` composes the argument prefix and the scalar
auxiliary vector in one caller-owned slice. The returned ranges use byte
offsets from the slice's logical origin and exclusive ends. The argument
count offset must be 16-byte aligned relative to that origin. The helper
places the auxiliary range directly after the environment null word on an
eight-byte boundary. It checks the sum with the auxiliary byte length,
including `AT_NULL`, against the same slice length. Leading and trailing
unused bytes stay outside the reported extent.

The planner describes the modeled blocks. A future launcher still validates
actual entry alignment, string backing, the complete auxiliary vector, and
admission and custody for the exact launch. Process result delivery and
retirement remain separate owner operations.

`StartupMetadataLayout::view` borrows the argument prefix and the adjacent
auxiliary block from that coordinate window. It rechecks the full extent
against the supplied slice before returning either block. The argument
view includes the count and both terminator slots, including the slot for
an empty environment. The auxiliary view includes the planned `AT_NULL`
slot. The byte views leave content validation and ownership with the caller.
An installed launcher still needs a complete ABI vector with verified
address-bearing entries and owner-bound backing for the exact launch.

### Copy hosted metadata bytes within one local window

`StartupMetadataLayout::copy_within` copies a caller-populated extent into
another planned extent in the same caller-owned slice. The two layouts
must have equal argument and environment slot counts and equal auxiliary
byte lengths. The method checks both full extents and rejects overlap
before writing. A successful retry writes only the destination extent.
The copy preserves opaque bytes without assigning pointers, placing
strings, or constructing a guest stack.

## First headless Linux console profile

The proposed first image is a single-threaded x86-64 Linux console sample
that writes a fixed message to standard output and exits. The ABI work for
that profile has distinct owners.

| Interface | Existing description or next dependency |
| --- | --- |
| ELF image | Admission needs the ELF64 class, little-endian encoding, machine, entry and loadable segment metadata. The image owner checks file and memory extents, permissions and generation before it lends an image. The current Doors scalar program-header pair describes only entry width and count. No Doors reader for this profile consumes a note header. [ELF program headers](https://gabi.xinuos.com/elf/07-pheader.html) |
| Process entry | The startup module describes argument and environment counts and relative ranges. The launcher still supplies the admitted entry, actual stack, and a complete auxiliary vector. |
| Console output | A write takes a descriptor number, buffer and byte count and reports the count actually written or a failure. [DescriptorNumber](linux/src/descriptor.rs) describes the signed 32-bit nonnegative number and the conventional stdout value of 1. The launch owner binds stdout to its own bounded sink. The number itself supplies no buffer, permission, or lookup. [POSIX write](https://pubs.opengroup.org/onlinepubs/9799919799/functions/write.html) · [POSIX standard descriptors](https://pubs.opengroup.org/onlinepubs/9799919799/basedefs/unistd.h.html) · [AMD64 psABI scalar sizes](https://gitlab.com/x86-psABIs/x86-64-ABI/-/blob/e1ce098331da5dbd66e1ffc74162380bcc213236/x86-64-ABI/low-level-sys-info.tex) |
| Exit | The Linux termination result already models an eight-bit normal exit separately from a signal. Authentic terminal delivery and same-launch retirement remain launcher and backend responsibilities. |

The descriptor type has the size and alignment of a signed 32-bit integer
on AMD64. It carries no host handle, guest address, or syscall execution.

The Linux write result is the count for one operation, expressed as a
nonnegative signed 64-bit byte count on x86-64 Linux LP64.
[WriteByteCount](linux/src/descriptor.rs) preserves zero and short successful
counts. The output owner still checks the count against the requested bytes
and the bound sink. Common's append helper reports the new occupied prefix
length, which can include bytes from previous operations. Normal process
exit remains a separate eight-bit status carried by LinuxTermination.
[POSIX write](https://pubs.opengroup.org/onlinepubs/9799919799/functions/write.html) · [Linux v6.12 ssize_t definition](https://github.com/torvalds/linux/blob/v6.12/include/uapi/asm-generic/posix_types.h)

### Linux hosted write-progress handoff

A hosted sink adapter can use [WriteByteCount](linux/src/descriptor.rs)
after one successful operation. Pass the request length and the before and
after byte lengths of the same retained prefix. The guest-visible count is
the growth for that operation. For example, appending 17 bytes to an
eight-byte prefix reports 17, even if the request was 20. The helper
rejects a shrinking prefix and growth beyond the request or the signed
return range. The output owner supplies the lengths from its own retained
state and still authenticates delivery for that exact launch.

The normal hosted Windows test entry point exercises the Windows adapter's
count slot through [inline tests](core/src/x64/tests.rs), including exact
writes, zero-byte success, and refusal without touching the count.
The [offline replay](../../docs/WINE_X64_OFFLINE_REPLAY.md) checks separate
eight- and seventeen-byte counts. The Windows entry point never calls the
Linux helper. The Linux [write-count fixture](linux/fixtures/write_byte_count.rs)
checks the numeric handoff when compiled to metadata. It opens no sink and
provides no evidence of a live write.

### Count return and stdout ownership

The installed launch owner must resolve descriptor 1 against the live
endpoint and retain its writable stdout binding before classifying either
success below. [WriteByteCount](linux/src/descriptor.rs) carries the signed
count for the completed operation. The endpoint, sink, budget, and
delivery authority stay with the owner.

| Qualified hosted control | ABI-facing success and output treatment |
| --- | --- |
| Empty request, already at the fixture's budget | Return zero and leave the occupied prefix and remaining budget unchanged. The success contributes no stdout bytes or output event. The hosted fixture supplies this behavior for its in-memory sink. Preserve the owner check on an installed path even for an empty request. [POSIX write](https://pubs.opengroup.org/onlinepubs/9799919799/functions/write.html) |
| Four requested bytes, two accepted after a three-byte prefix | Return two after the append succeeds. The occupied prefix advances to five and the only new output is the accepted two-byte slice. The owner authenticates delivery of those bytes separately for the same launch. |

The [hosted test](linux/fixtures/write_progress_hosted.rs) checks both
controls in that order, including the untouched suffix and the unchanged
buffer after the empty operation. Its numeric result leaves failure
classification, including a nonempty request with zero accepted bytes, to
the sink owner. The current [Windows result collector](result/src/lib.rs#L120)
uses authenticated source metadata and rejects empty stdout records. An
installed Linux adapter still needs an owner-provided endpoint-bound sink
and authenticated ingress before it can deliver output. Closing ingress
and confirming exact launch retirement remain separate gates for
publication. [Launcher result ownership](../../docs/platform/LAUNCHER_APPLICATION_RESULT_OWNER.md)

### Hosted descriptor position and future syscall handoff

The [hosted input query](linux/src/input.rs) reports the seek policy and
signed 64-bit byte offset of a caller's borrowed input description.
A sequential-only description exposes no seek offset. Copies of the
reported value carry only the observation. The [caller walkthrough](linux/README.md#observe-an-admitted-input-position)
shows how aliases share position while independent descriptions retain
their own cursors.

For a future x86-64 Linux guest, the Doors Linux personality's
process-local descriptor table owner resolves the request. The launcher
owns admission for the exact active
[application endpoint and launch generation](../system/kernel/src/application_microvm.rs#L72).
The descriptor owner would bind each
[descriptor number](linux/src/descriptor.rs#L7) in the authenticated
process's table to the exact admitted open description and its retained
grant. The hosted personality currently receives borrowed descriptions
directly. The process-local resolver is a future integration boundary.

For a position query, the owner checks that the slot still resolves to
the same admitted description and that the retained grant permits the
observation. It borrows that description under the existing grant for
the duration of the operation. Aliases resolve to the same description.
Independent opens keep separate descriptions even when they share backing.
Revoked or stale bindings stop at the owner boundary, including when a
numeric slot has been reused. An absent descriptor in an authenticated
table is an EBADF case. The kernel's existing
[exact-generation capability authorization](../system/kernel/src/capability.rs#L163)
illustrates the distinction between a slot number and an authorized
binding. The query returns only the observation.

For an admitted seekable description, the adapter could translate
the zero-displacement SEEK_CUR form of lseek into this observation
and return the signed offset. For an admitted sequential-only
description, that form would yield ESPIPE. Other supported seek
forms must decode the origin and signed displacement, confirm the
request before changing the cursor, and translate refusals at the
ABI boundary. A read needs a separately validated writable guest
span and a transfer contract that preserves the cursor if the guest
copy fails. A positioned read also needs the admitted seekable
description and an explicit offset of its own.

At finite EOF, a nonempty hosted read reports a successful count of zero
with the position and destination preserved. An independently opened
description keeps its own offset and can still return bytes. In a future
adapter the zero count is a read result for the resolved description, while
the position observation remains the offset for that description.

The snapshot's modeled attribute is seekability. Status flags,
file metadata, descriptor duplication, close and retirement require
their own owner contracts. The hosted alias lifetime covers a
borrowed description during its use.
[Linux lseek](https://man7.org/linux/man-pages/man2/lseek.2.html) ·
[Linux read](https://man7.org/linux/man-pages/man2/read.2.html)

#### Encode a copied position for a hosted caller

`InputPosition::write_seek_offset_le` writes a seekable snapshot as eight
little-endian bytes at the start of caller-owned storage. It preserves the
unused suffix and leaves the destination untouched for a short buffer or
an absent or negative offset. The caller can retry the same snapshot in
a larger slice even if the underlying cursor has moved.

Linux x86-64 LP64 `off_t` is a signed 64-bit quantity. The zero-displacement
`SEEK_CUR` form observes the current offset, and `lseek` returns that value
as a scalar. The byte encoding here is a hosted data format. The owner
still resolves the description and its grant before taking a snapshot.
The [hosted fixture](linux/fixtures/input_position_bytes_hosted.rs)
checks byte order, a short-buffer retry, and an unchanged live cursor.
[Linux v6.12 lseek](https://github.com/torvalds/linux/blob/adc218676eef25575469234709c2d87185ca223a/fs/read_write.c#L108) ·
[glibc 2.40 x86 offset types](https://github.com/bminor/glibc/blob/3d1aed874918c466a4477af1da35983ab036690e/sysdeps/unix/sysv/linux/x86/bits/typesizes.h#L51)

### Directory enumeration and cursor ownership

[`InputPosition`](linux/src/input.rs#L41) describes a byte-input offset
or a sequential-only input. Directory enumeration uses a separate
continuation. [Storage's typed page API](../services/storage/src/directory.rs#L1366)
checks the current `ENUMERATE` grant on each request and returns the
number of rows written and an optional continuation for the same parent
and generation. An empty row buffer on a nonempty directory returns
`Capacity`. The continuation grants no access.

A future Linux directory adapter needs to distinguish the start of a
listing, a saved continuation, and an exhausted listing. `None` on input
starts a listing. `None` on a successful reply means the page was final,
including a reply that still contains rows. After delivering that last
page, record exhaustion so the next call does not restart the listing.
The process-local descriptor owner would retain this state on the open
directory description. Aliases would share it, and an independent open
would start its own listing.

The [Linux `getdents64` contract](https://man7.org/linux/man-pages/man2/getdents.2.html)
uses the number of bytes delivered as the successful result and zero
at end of directory. Its `d_off` field is an opaque directory-stream
position. The Storage row count and continuation stay with the directory
owner. The hosted [Storage pagination fixtures](../../docs/gigafs/NAMESPACE_MODEL.md#portable-adapter-ownership)
cover the typed page result. Doors Linux has no directory descriptor,
`getdents64` adapter, or directory cookie mapping yet.

[`Dirent64Layout`](linux/src/dirent.rs) describes the fixed fields and
record-relative extent for one x86-64 directory entry. Supply the validated
name's byte length before its NUL. The layout reserves the terminator and
rounds the total size to eight bytes within the 16-bit record length.
The layout computes metadata only. The eventual owner validates names,
supplies inode and stream-position values, and controls record delivery.
[Linux v6.12 directory record](https://github.com/torvalds/linux/blob/v6.12/include/linux/dirent.h) ·
[Linux v6.12 record sizing](https://github.com/torvalds/linux/blob/v6.12/fs/readdir.c)

[`write_record`](linux/src/dirent.rs) writes one little-endian record into
a caller-owned byte slice after checking capacity for the complete padded
record. Supply the validated name, inode, entry type and opaque stream
position. It initializes the terminator and padding, preserves the unused
suffix, and returns the byte count. The caller retains directory admission,
name policy and stream position.

The [hosted record-listing fixture](linux/fixtures/dirent64_listing_hosted.rs)
uses `DirectoryListing::read_page` with a byte destination. A caller-owned
provider writes one admitted row per call. The listing advances only after
a complete record is written, so a short destination can retry the same
continuation. This fixture uses fabricated rows and stream positions. An
installed directory owner would still have to supply the admitted rows
and their guest-visible positions.

[`read_dirent64_page`](linux/src/directory.rs) combines complete records
in one caller-owned byte slice. Supply one admitted row and its successor
cursor per provider call. Storage can supply that pair with a one-row
typed page. The listing saves a successor only after its record is written.
A non-fitting row stays pending for retry. The result carries the written
byte prefix and a stop reason, so a full buffer stays distinct from EOF.
An error after earlier records preserves their bytes and advances only
through those records. Consume that prefix before retrying into fresh
space. If the provider temporarily fails before supplying another row,
the retry receives the same saved cursor. A zero-byte error leaves the
destination intact. A separate listing can reach EOF while the first
listing waits for the provider.

With no remaining capacity, the page reader stops before calling the
provider again. An exact-fit page with a saved cursor reports
`BufferFull`. A later call with space can discover EOF at that cursor.
Once exhausted, the listing reports `Exhausted` even with an empty
destination and leaves the provider and destination untouched.

The [hosted multi-record fixture](linux/fixtures/dirent64_page_hosted.rs)
uses synthetic rows and cursors. Build `org.mrml.library.doors-linux`
with the pinned MRML frontend and use the [Linux test-harness recipe](linux/README.md#observe-clean-exit-after-buffered-output-and-eof)
with `packages/doors/linux/fixtures/dirent64_page_hosted.rs`. The
additional selectors are:

~~~text
REPLAY paused_directory_page_keeps_its_prefix_and_retries_after_peer_eof --exact --test-threads=1
REPLAY empty_and_exact_directory_pages_do_not_poll_a_saved_cursor --exact --test-threads=1
~~~

### First-console admission evidence

For the single-write fixture, record the exact expected output bytes and
normal exit code alongside the chosen immutable image. The rows below
distinguish source evidence from what an installed owner must establish
for that same launch.

| Boundary | Reviewed evidence | Required owner evidence |
| --- | --- | --- |
| Image | The compiler's [ELF image type](../compiler/core/src/linker.rs#L8349) exposes emitted bytes. The existing [kernel executable verifier](../system/kernel/src/artifact.rs#L181) validates PE. The [auxiliary fixture](linux/fixtures/auxiliary_vector.rs) statically checks the optional 56-byte program-header entry width and ordinary count as a pair. | An ELF admission owner must verify the selected image's identity and generation, validate its file and loadable segment extents and permissions, and lend those exact immutable bytes. |
| Entry and stack | [Common layout](common/src/launch_layout.rs) describes image, entry, and stack ranges. The hosted [launch plan](result/src/launch_plan.rs) checks containment, nonoverlap, and proposed permissions. The [startup layout](linux/fixtures/startup_layout.rs) and [borrowed view](linux/fixtures/startup_view.rs) statically check the aligned relative entry prefix and contiguous blocks. | The launcher must bind the entry, installed permissions, actual stack and startup backing, and complete auxiliary data to the admitted image and endpoint. |
| Stdout | The [descriptor fixture](linux/fixtures/descriptor_number.rs) statically checks the four-byte selector and stdout value 1. | The launch owner must bind descriptor 1 to the same launch's bounded sink and retain that binding with the active endpoint. |
| Write result | The optional [write-count fixture](linux/fixtures/write_byte_count.rs) statically checks the eight-byte count and exact scalar values. [Common's append helper](common/src/console_bytes.rs) returns the occupied prefix after appending. | Before ingress closes, the output owner must authenticate the delivery and verify the expected bytes and that the reported count agrees with the bytes accepted for this write, within the request and sink limits. |
| Exit and release | The [termination fixture](linux/fixtures/termination.rs) statically distinguishes an eight-bit normal status from signal, stop, and continuation. | Authenticate the expected terminal event before closing ingress. Publish the bytes and status only after the backend owner confirms teardown and retirement of the exact launch's projection and private backing. [Launcher retirement evidence](../../docs/platform/LAUNCHER_APPLICATION_RESULT_OWNER.md) |

## Installed owner checklist

1. The application owner must lend the immutable verified image for the
   selected generation. The backend binds the checked entry, stack,
   process-argument backing, and separate stdout grant to the admitted
   application endpoint.
2. The projected console and lifecycle owner must authenticate bounded
   output and the terminal event for that exact launch while ingress
   remains open.
3. The result owner closes ingress and checks exact guest teardown. Live
   publication requires separate owner confirmation that the same launch's
   projection and private backing retired. Local result validation alone
   does not establish that confirmation.

[Doors lifecycle](LIFECYCLE.md) · [Launcher result ownership](../../docs/platform/LAUNCHER_APPLICATION_RESULT_OWNER.md)
